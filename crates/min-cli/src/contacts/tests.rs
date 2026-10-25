// SPDX-License-Identifier: Apache-2.0
use super::*;

fn scratch(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("min-cli-contacts-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    path_for(&dir.join("desk.identity"))
}

#[test]
fn a_contact_is_remembered_once_and_read_back() {
    let path = scratch("remember");
    assert_eq!(path.file_name().unwrap(), "desk.contacts");
    assert!(load(&path).unwrap().is_empty(), "no file, no contacts");
    let (a, b) = ([1u8; ADDRESS_LEN], [2u8; ADDRESS_LEN]);
    assert!(remember(&path, &a).unwrap());
    assert!(!remember(&path, &a).unwrap(), "already there");
    assert!(remember(&path, &b).unwrap());
    assert_eq!(load(&path).unwrap(), HashSet::from([a, b]));
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
}

#[test]
fn a_broken_contacts_file_is_an_error_not_an_empty_list() {
    let path = scratch("broken");
    std::fs::write(&path, "abcd\n").unwrap();
    assert!(load(&path).is_err());
}
