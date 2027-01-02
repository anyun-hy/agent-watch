#![forbid(unsafe_code)]
#![recursion_limit = "256"]

//! Pure policy functions. No I/O, clocks, process control, account access or launch authority.
//! A matching proxy chain does not establish connection identity or prove absence of leaks.

pub mod account;
pub mod agent_registry;
pub mod audit;
pub mod bgp_topology;
pub mod channel;
pub mod cli;
pub mod config;
pub mod controlled_launch;
pub mod conversation_sync;
pub mod error;
pub mod evidence;
pub mod guard_event;
pub mod i18n;
pub mod i18n_catalog;
pub mod ip_intel;
pub mod json_value;
pub mod microkernel_catalog;
pub mod network;
pub mod observation;
pub mod pf_policy;
pub mod presentation;
pub mod policy;
pub mod process_roots;
pub mod processes;
pub mod receipts;
pub mod region;
pub mod release_source;
pub mod risk;
pub mod scheduler;
pub mod session;
pub mod slot_passport;
pub mod stun;
pub mod tag_config;
pub mod tag_flow;
pub mod tag_policy;
pub mod time_parse;
pub mod vpn;
pub mod vpn_profile;
