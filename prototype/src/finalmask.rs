//! Xray's `finalmask` TCP fragmentation of the TLS hello (`packets: tlshello`):
//! the first handshake record leaves as several smaller records.

use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use tokio::io::{self, AsyncWrite, AsyncWriteExt};

use crate::xhttp_config::Range;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalMask {
    #[serde(default)]
    tcp: Vec<Mask>,
    #[serde(default)]
    pub udp: Vec<crate::udpmask::Mask>,
    /// For the QUIC transports; the others ignore it, as Xray does.
    #[serde(default, rename = "quicParams")]
    pub quic_params: Option<crate::quic::Params>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mask {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    settings: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FragmentSettings {
    #[serde(default)]
    packets: String,
    #[serde(default)]
    length: Range,
    #[serde(default)]
    delay: Range,
    #[serde(default)]
    lengths: Vec<Range>,
    #[serde(default)]
    delays: Vec<Range>,
    #[serde(default)]
    max_split: Range,
}

#[derive(Debug)]
pub struct Fragment {
    lengths: Vec<Range>,
    delays: Vec<Range>,
    max_split: Range,
}

impl FinalMask {
    pub fn compile(mut self) -> Result<Option<Fragment>> {
        ensure!(self.udp.is_empty(), "UDP finalmask needs a QUIC transport");
        ensure!(
            self.tcp.len() <= 1,
            "stacked TCP finalmasks are not supported"
        );
        let Some(mask) = self.tcp.pop() else {
            return Ok(None);
        };
        if mask.kind != "fragment" {
            bail!("unsupported finalmask type {}", mask.kind);
        }
        let settings: FragmentSettings =
            serde_json::from_value(mask.settings).context("unsupported fragment settings")?;
        ensure!(
            settings.packets.eq_ignore_ascii_case("tlshello"),
            "only fragment packets=tlshello is supported"
        );
        let or_single = |list: Vec<Range>, one| if list.is_empty() { vec![one] } else { list };
        let lengths = or_single(settings.lengths, settings.length);
        ensure!(
            lengths.last().is_some_and(|last| last.from > 0),
            "fragment length cannot be 0"
        );
        Ok(Some(Fragment {
            lengths,
            delays: or_single(settings.delays, settings.delay),
            max_split: settings.max_split,
        }))
    }
}

impl Fragment {
    /// Cuts the handshake record at the start of `first` into records; `None`
    /// when there is no such record. Also returns what follows it.
    fn records<'a>(&self, first: &'a [u8]) -> Option<(Vec<Vec<u8>>, &'a [u8])> {
        if first.len() <= 5 || first[0] != 22 {
            return None;
        }
        let end = 5 + usize::from(u16::from_be_bytes([first[3], first[4]]));
        let data = first.get(5..end)?;
        let limit = self.max_split.random();
        let mut records = Vec::new();
        let mut from = 0;
        loop {
            let range = self.lengths[records.len().min(self.lengths.len() - 1)];
            let mut to = from + range.random();
            if to > data.len() || limit > 0 && records.len() + 1 >= limit {
                to = data.len();
            }
            let mut record = first[..3].to_vec();
            record.extend_from_slice(&((to - from) as u16).to_be_bytes());
            record.extend_from_slice(&data[from..to]);
            records.push(record);
            from = to;
            if from == data.len() {
                return Some((records, &first[end..]));
            }
        }
    }

    /// Writes the first bytes of a connection, fragmented if they are a hello.
    pub async fn write(
        &self,
        socket: &mut (impl AsyncWrite + Unpin),
        first: &[u8],
    ) -> io::Result<()> {
        let Some((records, rest)) = self.records(first) else {
            return socket.write_all(first).await;
        };
        // Without delays the records still leave in one write.
        if self.delays.len() == 1 && self.delays[0].to == 0 {
            socket.write_all(&records.concat()).await?;
        } else {
            for (index, record) in records.iter().enumerate() {
                socket.write_all(record).await?;
                socket.flush().await?;
                let delay = self.delays[index.min(self.delays.len() - 1)];
                if delay.to > 0 {
                    tokio::time::sleep(Duration::from_millis(delay.random() as u64)).await;
                }
            }
        }
        socket.write_all(rest).await?;
        socket.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(settings: serde_json::Value) -> Fragment {
        let mask: FinalMask = serde_json::from_value(
            serde_json::json!({"tcp": [{"type": "fragment", "settings": settings}]}),
        )
        .unwrap();
        mask.compile().unwrap().unwrap()
    }

    #[test]
    fn splits_the_first_record_within_the_limits() {
        let fragment = fragment(serde_json::json!(
            {"packets": "tlshello", "length": "100-200", "delay": "10-20", "maxSplit": "3-6"}));
        let body: Vec<u8> = (0..1000).map(|i| i as u8).collect();
        let mut first = vec![22, 3, 1, 3, 232];
        first.extend(&body);
        first.extend([20, 3, 3, 0, 1, 1]);
        let (records, rest) = fragment.records(&first).unwrap();
        assert!((3..=6).contains(&records.len()), "{}", records.len());
        assert!(
            records[..records.len() - 1]
                .iter()
                .all(|r| (105..=205).contains(&r.len()))
        );
        assert!(records.iter().all(|record| record[..3] == [22, 3, 1]));
        let joined: Vec<u8> = records
            .iter()
            .flat_map(|record| record[5..].to_vec())
            .collect();
        assert_eq!(joined, body);
        assert_eq!(rest, [20, 3, 3, 0, 1, 1]);
        assert!(fragment.records(b"GET / HTTP/1.1").is_none());
    }

    #[test]
    fn other_masks_are_refused() {
        let mask: FinalMask =
            serde_json::from_value(serde_json::json!({"tcp": [{"type": "sudoku"}]})).unwrap();
        assert!(mask.compile().is_err());
    }
}
