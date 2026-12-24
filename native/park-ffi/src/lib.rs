// 模块里的测试与 tests/ 共用同一份演示环境，那边以包名引用这个库。
#[cfg(test)]
extern crate self as park_ffi;

mod backup;
#[cfg(test)]
mod backup_tests;
mod categories;
pub use categories::{FavoriteEdit, FavoriteIdentity, LibraryCategory};
mod contract;
pub use backup::{
    backup_includes_sites, inspect_backup_file, BackupInspection, BackupKind, BackupScope,
    BackupWithheldRows, KeywordHistoryEdit, RestoredSource, SparedAutomaticBackup,
};
mod comic_import;
mod exports;
pub use exports::ComicFormat;
mod lockout;
pub use lockout::*;
mod novel;
mod offline;
mod preferences;
mod recovery;
mod source_service;
mod storage;
mod storage_usage;
pub use storage_usage::*;
mod tavern;
mod tavern_chat;
pub use contract::*;
pub use novel::*;
pub use offline::*;
pub use preferences::*;
pub use recovery::RecoveryBrowser;
pub use source_service::*;
pub use storage::*;
pub use tavern::*;
pub use tavern_chat::*;

uniffi::setup_scaffolding!();

/// Both native WebViews evaluate the same declarative confirmation rules.
#[uniffi::export]
pub fn document_confirmation_script() -> String {
    include_str!("confirmation.js").to_owned()
}
