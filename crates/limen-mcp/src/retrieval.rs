//! Dependency-free hybrid retrieval: BM25 + a hashed dense projection + RRF.
//!
//! The dense side is a deterministic random-indexing projection of the same
//! lexical features (feature hashing into a fixed-width vector), which gives a
//! genuinely different similarity signal from BM25 without shipping an
//! embedding model. In production the dense projector can be swapped for a
//! real embedding client behind the same interface.

use limen_core::fnv1a64;
use std::collections::HashMap;

const DIMENSIONS: usize = 96;
const K1: f64 = 1.5;
const B: f64 = 0.75;
const RRF_K: f64 = 60.0;

/// Lexical tokens plus character n-grams, so compound and CJK names still
/// contribute to retrieval.
pub fn tokenize(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut tokens: Vec<String> = Vec::new();
    let mut ascii_run = String::new();
    let mut cjk_run: Vec<char> = Vec::new();

    let flush_ascii = |run: &mut String, out: &mut Vec<String>| {
        if run.len() >= 2 {
            out.push(std::mem::take(run));
        } else {
            run.clear();
        }
    };
    let flush_cjk = |run: &mut Vec<char>, out: &mut Vec<String>| {
        if run.len() == 1 {
            out.push(run[0].to_string());
        } else {
            for pair in run.windows(2) {
                out.push(pair.iter().copied().collect::<String>());
            }
        }
        run.clear();
    };

    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            flush_cjk(&mut cjk_run, &mut tokens);
            ascii_run.push(ch);
        } else if ch.is_alphabetic() {
            flush_ascii(&mut ascii_run, &mut tokens);
            cjk_run.push(ch);
        } else {
            flush_ascii(&mut ascii_run, &mut tokens);
            flush_cjk(&mut cjk_run, &mut tokens);
        }
    }
    flush_ascii(&mut ascii_run, &mut tokens);
    flush_cjk(&mut cjk_run, &mut tokens);
    tokens
}

struct IndexedDoc {
    name: String,
    tokens: Vec<String>,
    tf: HashMap<String, f64>,
    dense: Vec<f64>,
}

#[derive(Debug, Clone)]
pub struct Match {
    pub name: String,
    pub bm25: f64,
    pub cosine: f64,
    pub rrf: f64,
}

pub struct HybridIndex {
    docs: Vec<IndexedDoc>,
    df: HashMap<String, usize>,
    avgdl: f64,
}

impl HybridIndex {
    /// `items` are `(tool name, searchable text)` pairs.
    pub fn build(items: &[(String, String)]) -> Self {
        let docs: Vec<IndexedDoc> = items
            .iter()
            .map(|(name, text)| {
                let tokens = tokenize(text);
                let mut tf: HashMap<String, f64> = HashMap::new();
                for token in &tokens {
                    *tf.entry(token.clone()).or_insert(0.0) += 1.0;
                }
                let mut dense = vec![0.0f64; DIMENSIONS];
                for (token, count) in &tf {
                    let hash = fnv1a64(token);
                    let index = (hash as usize) % DIMENSIONS;
                    let sign = if hash & 1 == 0 { 1.0 } else { -1.0 };
                    dense[index] += sign * (1.0 + count.ln());
                }
                normalize(&mut dense);
                IndexedDoc {
                    name: name.clone(),
                    tokens,
                    tf,
                    dense,
                }
            })
            .collect();

        let mut df: HashMap<String, usize> = HashMap::new();
        for doc in &docs {
            for token in doc.tf.keys() {
                *df.entry(token.clone()).or_insert(0) += 1;
            }
        }
        let avgdl = if docs.is_empty() {
            0.0
        } else {
            docs.iter().map(|d| d.tokens.len() as f64).sum::<f64>() / docs.len() as f64
        };
        Self { docs, df, avgdl }
    }

    pub fn len(&self) -> usize {
        self.docs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }

    fn bm25_scores(&self, query: &[String]) -> Vec<f64> {
        self.docs
            .iter()
            .map(|doc| {
                query
                    .iter()
                    .map(|term| {
                        let tf = match doc.tf.get(term) {
                            Some(tf) => *tf,
                            None => return 0.0,
                        };
                        let n = self.docs.len() as f64;
                        let doc_freq = *self.df.get(term).unwrap_or(&1) as f64;
                        let idf = (1.0 + (n - doc_freq + 0.5) / (doc_freq + 0.5)).ln();
                        let length = doc.tokens.len() as f64;
                        let norm = 1.0 - B + B * length / self.avgdl.max(1.0);
                        idf * (tf * (K1 + 1.0)) / (tf + K1 * norm)
                    })
                    .sum()
            })
            .collect()
    }

    fn cosine_scores(&self, query: &str) -> Vec<f64> {
        let terms = tokenize(query);
        let mut vector = vec![0.0f64; DIMENSIONS];
        for term in terms {
            let hash = fnv1a64(&term);
            let index = (hash as usize) % DIMENSIONS;
            let sign = if hash & 1 == 0 { 1.0 } else { -1.0 };
            vector[index] += sign;
        }
        normalize(&mut vector);
        self.docs
            .iter()
            .map(|doc| {
                doc.dense
                    .iter()
                    .zip(vector.iter())
                    .map(|(a, b)| a * b)
                    .sum::<f64>()
            })
            .collect()
    }

    /// Reciprocal rank fusion of both ranked lists.
    pub fn search(&self, query: &str, k: usize) -> Vec<Match> {
        if self.docs.is_empty() || k == 0 {
            return Vec::new();
        }
        let terms = tokenize(query);
        let bm25 = self.bm25_scores(&terms);
        let cosine = self.cosine_scores(query);

        let mut bm25_order: Vec<usize> = (0..self.docs.len()).collect();
        bm25_order.sort_by(|a, b| {
            bm25[*b]
                .partial_cmp(&bm25[*a])
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let mut dense_order: Vec<usize> = (0..self.docs.len()).collect();
        dense_order.sort_by(|a, b| {
            cosine[*b]
                .partial_cmp(&cosine[*a])
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let mut rrf = vec![0.0f64; self.docs.len()];
        for (rank, index) in bm25_order.iter().enumerate() {
            rrf[*index] += 1.0 / (RRF_K + rank as f64 + 1.0);
        }
        for (rank, index) in dense_order.iter().enumerate() {
            rrf[*index] += 1.0 / (RRF_K + rank as f64 + 1.0);
        }

        let mut order: Vec<usize> = (0..self.docs.len()).collect();
        order.sort_by(|a, b| {
            rrf[*b]
                .partial_cmp(&rrf[*a])
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(
                    bm25[*b]
                        .partial_cmp(&bm25[*a])
                        .unwrap_or(std::cmp::Ordering::Equal),
                )
                .then(self.docs[*a].name.cmp(&self.docs[*b].name))
        });
        order.truncate(k);
        order
            .into_iter()
            .map(|index| Match {
                name: self.docs[index].name.clone(),
                bm25: bm25[index],
                cosine: cosine[index],
                rrf: rrf[index],
            })
            .collect()
    }
}

fn normalize(vector: &mut [f64]) {
    let norm = vector.iter().map(|x| x * x).sum::<f64>().sqrt();
    if norm > 0.0 {
        for value in vector.iter_mut() {
            *value /= norm;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_handles_ascii_and_cjk() {
        let tokens = tokenize("SearchWeb 查询天气");
        assert!(tokens.iter().any(|token| token == "searchweb"));
        assert!(tokens.iter().any(|token| token == "查询"));
        assert!(tokens.iter().any(|token| token == "询天"));
    }

    #[test]
    fn hybrid_search_ranks_relevant_tool_first() {
        let items = vec![
            (
                "search_web".to_string(),
                "search the web for current news".to_string(),
            ),
            (
                "send_email".to_string(),
                "send an email to a recipient".to_string(),
            ),
            (
                "query_weather".to_string(),
                "query weather forecast for a city".to_string(),
            ),
            ("delete_db".to_string(), "drop a database table".to_string()),
        ];
        let index = HybridIndex::build(&items);
        let hits = index.search("look up the latest news online", 2);
        assert_eq!(hits[0].name, "search_web");
        assert!(hits[0].rrf > hits[1].rrf);
    }
}
