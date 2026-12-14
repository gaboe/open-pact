use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub time: String,
    pub sent_b64: String,
    pub sent_sha256: String,
    pub response_b64: String,
    pub response_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub response_incomplete: bool,
    /// The gateway this send went to, as an origin (`scheme://host[:port]`: no path and no
    /// credentials). Records from before this field have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// The pseudonym of the device key that signed the claim of this send. Records from before
    /// this field have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// A second record of an accepted send, with the same bytes: the transparency log in the
    /// answer did not verify. It follows the first record of that send, and the pair never counts
    /// as a successful send.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unverified: bool,
}

impl Record {
    pub fn sent(&self) -> io::Result<Vec<u8>> {
        decode(&self.sent_b64, &self.sent_sha256)
    }

    pub fn response(&self) -> io::Result<Vec<u8>> {
        decode(&self.response_b64, &self.response_sha256)
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn decode(b64: &str, sha256: &str) -> io::Result<Vec<u8>> {
    let bytes = STANDARD
        .decode(b64)
        .map_err(|e| invalid(format!("bad base64: {e}")))?;
    if hex::encode(Sha256::digest(&bytes)) != sha256 {
        return Err(invalid("sha256 mismatch"));
    }
    Ok(bytes)
}

#[cfg(test)]
pub fn append(path: &Path, sent_bytes: &[u8], response_bytes: &[u8]) -> io::Result<()> {
    append_with_status(path, sent_bytes, response_bytes, None)
}

#[cfg(test)]
pub fn append_with_status(
    path: &Path,
    sent_bytes: &[u8],
    response_bytes: &[u8],
    status: Option<u16>,
) -> io::Result<()> {
    append_to(path, sent_bytes, response_bytes, status, None, None)
}

/// Appends one record. `destination` is the origin of the gateway the bytes went to, and `device`
/// the pseudonym of the key that signed the claim in the bytes.
#[cfg(test)]
pub fn append_to(
    path: &Path,
    sent_bytes: &[u8],
    response_bytes: &[u8],
    status: Option<u16>,
    destination: Option<String>,
    device: Option<String>,
) -> io::Result<()> {
    append_record(
        path,
        &make_record(sent_bytes, response_bytes, status, destination, device),
    )
}

/// Appends `record` as one line of the log at `path`.
pub fn append_record(path: &Path, record: &Record) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        crate::home_fs::create_dir_all(dir)?;
    }
    let mut line = serde_json::to_vec(record).map_err(io::Error::other)?;
    line.push(b'\n');
    let mut file = crate::home_fs::open(path, crate::home_fs::Open::Append)?;
    if file.metadata()?.len() > 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        if last[0] != b'\n' {
            file.write_all(b"\n")?;
        }
    }
    file.write_all(&line)?;
    file.sync_all()
}

pub(crate) fn make_record(
    sent_bytes: &[u8],
    response_bytes: &[u8],
    status: Option<u16>,
    destination: Option<String>,
    device: Option<String>,
) -> Record {
    Record {
        time: open_pact_core::timestamp::rfc3339_secs(time::OffsetDateTime::now_utc()),
        sent_b64: STANDARD.encode(sent_bytes),
        sent_sha256: hex::encode(Sha256::digest(sent_bytes)),
        response_b64: STANDARD.encode(response_bytes),
        response_sha256: hex::encode(Sha256::digest(response_bytes)),
        status,
        response_incomplete: false,
        destination,
        device,
        unverified: false,
    }
}

pub fn read(path: &Path) -> io::Result<Vec<Record>> {
    Ok(read_with_lines(path)?
        .into_iter()
        .map(|(_, record)| record)
        .collect())
}

pub fn read_lenient(path: &Path) -> io::Result<(Vec<Record>, usize)> {
    read_newest(path, None)
}

#[cfg(test)]
thread_local! {
    /// The most records `read_newest` held at one time on this thread.
    static HELD_MOST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The readable records of the log, oldest first, and how many lines could not be read. With
/// `limit`, only the newest `limit` records are kept: the file is read one line at a time, so the
/// memory it takes does not grow with the log. Every line still counts as readable or damaged.
pub fn read_newest(path: &Path, limit: Option<usize>) -> io::Result<(Vec<Record>, usize)> {
    let (numbered, damaged) = read_newest_numbered(path, limit)?;
    Ok((
        numbered.into_iter().map(|(_, record)| record).collect(),
        damaged,
    ))
}

/// The newest `limit` readable records, oldest first, found by reading the end of the file only: its
/// cost does not grow with the log, which a reader that polls needs. The window at the end of the
/// file grows until it holds `limit` records or the whole file. A damaged line is skipped.
pub fn read_tail(path: &Path, limit: usize) -> io::Result<Vec<Record>> {
    let mut file = match crate::home_fs::open_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let length = file.metadata()?.len();
    let mut window = FIRST_WINDOW;
    loop {
        let (lines, whole_file) = end_lines(&mut file, length, window)?;
        let mut records: Vec<Record> = lines
            .split(|byte| *byte == b'\n')
            .filter_map(readable)
            .collect();
        if records.len() >= limit || whole_file {
            records.drain(..records.len().saturating_sub(limit));
            return Ok(records);
        }
        window = window.saturating_mul(4);
    }
}

/// The newest readable record of the log that `wanted` accepts, looked for in the last `max_bytes`
/// bytes of the file and no further: the search is bounded by bytes, not by a count of records, and
/// its cost does not grow with the log. A damaged line is skipped.
pub fn newest_where(
    path: &Path,
    max_bytes: u64,
    mut wanted: impl FnMut(&Record) -> bool,
) -> io::Result<Option<Record>> {
    let mut file = match crate::home_fs::open_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let length = file.metadata()?.len();
    let mut window = FIRST_WINDOW.min(max_bytes);
    loop {
        let (lines, whole_file) = end_lines(&mut file, length, window)?;
        let found = lines
            .rsplit(|byte| *byte == b'\n')
            .filter_map(readable)
            .find(|record| wanted(record));
        if found.is_some() || whole_file || window >= max_bytes {
            return Ok(found);
        }
        window = window.saturating_mul(4).min(max_bytes);
    }
}

/// The size of the first window that a tail reader reads at the end of the log.
const FIRST_WINDOW: u64 = 64 * 1024;

/// The whole lines in the last `window` bytes of a file of `length` bytes, and whether they reach
/// the start of the file. A window that starts inside a line drops that line: it is cut.
fn end_lines(
    file: &mut (impl Read + Seek),
    length: u64,
    window: u64,
) -> io::Result<(Vec<u8>, bool)> {
    let start = length.saturating_sub(window);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(length - start).read_to_end(&mut bytes)?;
    if start > 0 {
        bytes = bytes
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or_else(Vec::new, |newline| bytes[newline + 1..].to_vec());
    }
    Ok((bytes, start == 0))
}

/// The record on `line`, when it reads and its bytes match their hashes.
fn readable(line: &[u8]) -> Option<Record> {
    serde_json::from_slice::<Record>(line)
        .ok()
        .filter(|record| record.sent().is_ok() && record.response().is_ok())
}

/// `read_newest`, with the line number of each record: its 0-based index among all the lines of
/// the file, blank and damaged ones included. Appends never move a line, so a number names one
/// record for the life of the log.
pub fn read_newest_numbered(
    path: &Path,
    limit: Option<usize>,
) -> io::Result<(Vec<(usize, Record)>, usize)> {
    read_newest_where(path, limit, |_| true)
}

/// `read_newest_numbered` without the `unverified` twins of a send: the twin is the same send, so
/// it must not use up a place of the limit.
pub fn read_newest_sends(
    path: &Path,
    limit: Option<usize>,
) -> io::Result<(Vec<(usize, Record)>, usize)> {
    read_newest_where(path, limit, |record| !record.unverified)
}

/// The records that `keep` accepts count against `limit`; the others are skipped, not damaged.
fn read_newest_where(
    path: &Path,
    limit: Option<usize>,
    keep: impl Fn(&Record) -> bool,
) -> io::Result<(Vec<(usize, Record)>, usize)> {
    use std::collections::VecDeque;
    let file = match crate::home_fs::open_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(error) => return Err(error),
    };
    let mut reader = io::BufReader::new(file);
    let mut line = Vec::new();
    let mut records = VecDeque::new();
    let mut damaged = 0;
    let mut number = 0;
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let line_number = number;
        number += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let record = serde_json::from_slice::<Record>(&line)
            .ok()
            .filter(|record| record.sent().is_ok() && record.response().is_ok());
        let Some(record) = record else {
            damaged += 1;
            continue;
        };
        if !keep(&record) {
            continue;
        }
        if limit.is_some_and(|limit| records.len() >= limit) {
            records.pop_front();
        }
        if limit != Some(0) {
            records.push_back((line_number, record));
        }
        #[cfg(test)]
        HELD_MOST.with(|most| most.set(most.get().max(records.len())));
    }
    Ok((records.into(), damaged))
}

pub fn read_with_lines(path: &Path) -> io::Result<Vec<(usize, Record)>> {
    let text = match crate::home_fs::read(path).and_then(|bytes| {
        String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            let line_number = index + 1;
            let record: Record = serde_json::from_str(line)
                .map_err(|e| invalid(format!("line {line_number}: {e}")))?;
            record
                .sent()
                .and_then(|_| record.response())
                .map_err(|e| invalid(format!("line {line_number}: {e}")))?;
            Ok((line_number, record))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn append_then_read_returns_exact_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/log.jsonl");
        let sent = b"{\"results\":{\"firewall\":\"on\"}}\x00\xff";
        let response = b"{\"ok\":true}\n";
        append(&path, sent, response).unwrap();
        append(&path, b"second", b"").unwrap();

        let records = read(&path).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].sent().unwrap(), sent);
        assert_eq!(records[0].response().unwrap(), response);
        assert_eq!(records[1].sent().unwrap(), b"second");
        assert_eq!(records[1].response().unwrap(), b"");
        assert_eq!(
            records[1].sent_sha256,
            "16367aacb67a4a017c8da8ab95682ccb390863780f7114dda0a0e0c55644c7c4"
        );
    }

    #[test]
    fn append_after_a_truncated_record_keeps_it_separate_and_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claims.jsonl");
        let damaged = b"{\"time\":";
        fs::write(&path, damaged).unwrap();

        append_with_status(&path, b"new claim", b"new response", Some(200)).unwrap();

        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(&[damaged.as_slice(), b"\n"].concat()));
        let (records, skipped) = read_lenient(&path).unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sent().unwrap(), b"new claim");
        assert_eq!(records[0].response().unwrap(), b"new response");
    }

    #[test]
    fn lenient_reader_keeps_valid_records_after_non_utf8_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claims.jsonl");
        append(&path, b"valid claim", b"valid response").unwrap();
        let valid = fs::read(&path).unwrap();
        let mut history = b"\xff\xfe{\"time\":\n".to_vec();
        history.extend_from_slice(&valid);
        fs::write(&path, &history).unwrap();

        let (records, damaged) = read_lenient(&path).unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sent().unwrap(), b"valid claim");
        assert_eq!(damaged, 1);
        assert_eq!(fs::read(&path).unwrap(), history);
    }

    #[test]
    fn the_tail_reader_gives_the_newest_records_and_reads_only_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claims.jsonl");
        assert!(
            read_tail(&path, 3).unwrap().is_empty(),
            "no file, no records"
        );
        // 300 records of about 1 KB: far more than the first window of the reader.
        let padding = vec![b'x'; 700];
        for number in 0..300 {
            append(&path, format!("claim {number}").as_bytes(), &padding).unwrap();
        }
        assert!(fs::metadata(&path).unwrap().len() > 256 * 1024);
        let tail = read_tail(&path, 3).unwrap();
        let sent: Vec<_> = tail.iter().map(|record| record.sent().unwrap()).collect();
        assert_eq!(
            sent,
            [
                b"claim 297".to_vec(),
                b"claim 298".to_vec(),
                b"claim 299".to_vec()
            ]
        );
        // A limit larger than the log gives the whole log, and the same as the full reader.
        let all = read_tail(&path, 1000).unwrap();
        assert_eq!(all, read_lenient(&path).unwrap().0);
        // A damaged newest line is skipped, and a line without its newline still counts.
        let mut text = fs::read(&path).unwrap();
        text.extend_from_slice(b"{\"time\":\n");
        fs::write(&path, &text).unwrap();
        let tail = read_tail(&path, 1).unwrap();
        assert_eq!(tail[0].sent().unwrap(), b"claim 299");
        assert!(read_tail(&path, 0).unwrap().is_empty());
    }

    #[test]
    fn the_newest_wanted_record_is_found_behind_many_others_within_the_byte_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claims.jsonl");
        assert!(newest_where(&path, 1 << 20, |_| true).unwrap().is_none());
        // One wanted record, then 300 others of about 1 KB: 300 KB, past the first window.
        let padding = vec![b'x'; 700];
        append(&path, b"wanted", b"{}").unwrap();
        for number in 0..300 {
            append(&path, format!("other {number}").as_bytes(), &padding).unwrap();
        }
        let wanted = |record: &Record| record.sent().is_ok_and(|sent| sent == b"wanted");
        let found = newest_where(&path, 1 << 20, wanted).unwrap();
        assert_eq!(found.unwrap().sent().unwrap(), b"wanted");
        // Bounded by bytes: a bound that does not reach it finds nothing.
        assert!(newest_where(&path, 64 * 1024, wanted).unwrap().is_none());
        // The newest of several wanted records wins, and a damaged line is skipped.
        append(&path, b"wanted", b"newer").unwrap();
        let mut text = fs::read(&path).unwrap();
        text.extend_from_slice(b"{\"time\":\n");
        fs::write(&path, &text).unwrap();
        let found = newest_where(&path, 1 << 20, wanted).unwrap().unwrap();
        assert_eq!(found.response().unwrap(), b"newer");
    }

    #[test]
    fn file_is_one_json_object_per_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        append(&path, b"a", b"b").unwrap();
        append(&path, b"c", b"d").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.ends_with('\n'));
        for line in text.lines() {
            serde_json::from_str::<serde_json::Value>(line).unwrap();
        }
    }

    #[test]
    fn append_never_rewrites_earlier_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        append(&path, b"a", b"b").unwrap();
        let first = fs::read_to_string(&path).unwrap();
        append(&path, b"c", b"d").unwrap();
        assert!(fs::read_to_string(&path).unwrap().starts_with(&first));
    }

    #[test]
    fn missing_file_reads_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read(&dir.path().join("none.jsonl")).unwrap().is_empty());
    }

    #[test]
    fn tampered_bytes_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        append(&path, b"original", b"resp").unwrap();
        let tampered = fs::read_to_string(&path)
            .unwrap()
            .replace(&STANDARD.encode(b"original"), &STANDARD.encode(b"changed!"));
        fs::write(&path, tampered).unwrap();
        let err = read(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("line 1"));
    }

    #[test]
    fn old_claim_record_parses_and_serializes_byte_for_byte() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claims.jsonl");
        let original = br#"{"time":"2026-10-01T00:00:00Z","sent_b64":"Y2xhaW0=","sent_sha256":"dd1b3c312cf7d816130354452e9629ce39355b0c534129dd26a08cd9a4502ede","response_b64":"b2s=","response_sha256":"2689367b205c16ce32ed4200942b8b8b1e262dfc70d9bc9fbc77c49699a4f1df"}"#;
        let mut record: Record = serde_json::from_slice(original).unwrap();
        assert_eq!(record.sent().unwrap(), b"claim");
        assert_eq!(record.response().unwrap(), b"ok");
        assert_eq!(serde_json::to_vec(&record).unwrap(), original);
        record.status = Some(200);
        fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        assert_eq!(read(&path).unwrap()[0].status, Some(200));
    }
    fn lines_of(count: usize) -> Vec<u8> {
        let mut text = Vec::new();
        for number in 0..count {
            let record = make_record(
                format!("sent {number}").as_bytes(),
                b"{}",
                Some(200),
                Some("https://pact.example.com".into()),
                None,
            );
            text.extend(serde_json::to_vec(&record).unwrap());
            text.push(b'\n');
        }
        text
    }

    #[test]
    fn a_destination_is_kept_in_its_record_and_an_older_record_has_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claims.jsonl");
        append(&path, b"older", b"{}").unwrap();
        append_to(
            &path,
            b"newer",
            b"{}",
            Some(200),
            Some("https://a.example:8443".into()),
            Some("pseudonym:fictional".into()),
        )
        .unwrap();

        let records = read(&path).unwrap();

        assert_eq!(records[0].destination, None);
        assert_eq!(records[0].device, None);
        assert_eq!(records[1].device.as_deref(), Some("pseudonym:fictional"));
        assert_eq!(
            records[1].destination.as_deref(),
            Some("https://a.example:8443")
        );
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(
            text.lines().next().unwrap().matches("destination").count(),
            0,
            "an absent destination is not written"
        );
        assert_eq!(
            text.lines().next().unwrap().matches("device").count(),
            0,
            "an absent device is not written"
        );
    }

    #[test]
    fn the_newest_records_are_kept_while_the_whole_log_is_read_a_line_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claims.jsonl");
        let mut text = lines_of(500);
        text.extend_from_slice(b"{\"time\":\n");
        text.extend(lines_of(500));
        fs::write(&path, text).unwrap();
        HELD_MOST.with(|most| most.set(0));

        let (records, damaged) = read_newest(&path, Some(20)).unwrap();

        assert_eq!(records.len(), 20);
        assert_eq!(damaged, 1, "a damaged line is counted wherever it lies");
        assert_eq!(records[19].sent().unwrap(), b"sent 499");
        assert_eq!(records[0].sent().unwrap(), b"sent 480");
        assert_eq!(
            HELD_MOST.with(|most| most.get()),
            20,
            "no more than the limit was held"
        );
        let (none, damaged) = read_newest(&path, Some(0)).unwrap();
        assert!(none.is_empty());
        assert_eq!(damaged, 1);
        assert_eq!(read_newest(&path, None).unwrap().0.len(), 1000);
    }
}

#[cfg(test)]
mod timestamp_pins {
    use super::*;

    #[test]
    fn record_time_is_whole_seconds_in_utc() {
        let time = make_record(b"", b"", None, None, None).time;
        assert_eq!(time.len(), 20, "{time}");
        assert!(
            time.bytes().enumerate().all(|(i, b)| match i {
                4 | 7 => b == b'-',
                10 => b == b'T',
                13 | 16 => b == b':',
                19 => b == b'Z',
                _ => b.is_ascii_digit(),
            }),
            "{time}"
        );
    }
}
