// SPDX-License-Identifier: Apache-2.0
//! Reader sketches of channels (TASK-164, from S8): the node writes a sketch
//! through when a pull changes it and reads them all back when it starts.
//! The encoding belongs to `min-node`; here a sketch is opaque bytes.

use min_identity::ADDRESS_LEN;

use crate::{Result, Store};

impl Store {
    /// Record the sketch of `channel`, replacing the one stored.
    pub fn channel_readers_save(&self, channel: &[u8; ADDRESS_LEN], sketch: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO channel_readers (channel, sketch) VALUES (?1, ?2)
             ON CONFLICT(channel) DO UPDATE SET sketch = excluded.sketch",
            rusqlite::params![channel.as_slice(), sketch],
        )?;
        Ok(())
    }

    /// Every stored sketch with its channel; a row whose channel has the
    /// wrong width is skipped.
    pub fn channel_readers_list(&self) -> Result<Vec<([u8; ADDRESS_LEN], Vec<u8>)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT channel, sketch FROM channel_readers")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (channel, sketch) = row?;
            if let Ok(channel) = channel.try_into() {
                out.push((channel, sketch));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_sketch_replaces_the_previous_one() {
        let store = Store::open_in_memory().unwrap();
        let channel = [3; ADDRESS_LEN];
        store.channel_readers_save(&channel, b"week 1").unwrap();
        store.channel_readers_save(&channel, b"week 2").unwrap();
        store
            .channel_readers_save(&[4; ADDRESS_LEN], b"other")
            .unwrap();
        let mut rows = store.channel_readers_list().unwrap();
        rows.sort();
        assert_eq!(
            rows,
            [
                (channel, b"week 2".to_vec()),
                ([4; ADDRESS_LEN], b"other".to_vec())
            ]
        );
    }
}
