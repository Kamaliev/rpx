//! Intelligence layer. Currently: learning sessions (design §10). Only domain aggregates are kept,
//! never traffic content, and every collection is bounded.

pub mod adaptive;
pub mod discovery;
pub mod graph;
pub mod kb;
pub mod learning;
pub mod scoring;
