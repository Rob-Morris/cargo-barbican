mod acceptance;
mod admission;
mod check;
mod collection;
mod consumer;
mod context;
mod frontend;
mod progress;
pub(crate) use progress::Target as ProgressTarget;
mod graph;
mod installation;
mod native;
mod output_files;
mod policy;
mod process;
mod store;
pub(crate) use frontend::{is_static, run};
mod apply_records;
mod repository;
mod source;

#[cfg(test)]
mod apply_tests;
mod exception_authoring;
#[cfg(test)]
mod fixture_evaluator;
mod git_dependency;
mod ioc_exception;
pub(crate) use ioc_exception::decode_exception;
