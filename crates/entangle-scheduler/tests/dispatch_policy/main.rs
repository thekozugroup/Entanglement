//! What a task asks for and what decides whether it runs: the component it
//! names, its resources and preferred nodes, and the determinism of its
//! plugin (spec §7.1, §7.3, §7.4, §7.5).

mod determinism;
mod mesh;
mod one_shot;
mod rerun;
mod streams;
mod support;
