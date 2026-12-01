//! Reads an XML property list into JSON by its structure: a dictionary, an array, a key and a value.
//! `plutil -convert json` does this on a Mac. The check of other systems has no `plutil`, and the
//! contract cases of the checks run everywhere, so the same reading is in plain code too. Only the
//! tags that `pwpolicy` and `plutil` write are read; any other shape is an error.

use serde_json::{Map, Number, Value};

#[derive(Clone, Copy)]
enum Token<'a> {
    Open(&'a str),
    Close(&'a str),
    Empty(&'a str),
    Text(&'a str),
}

const BAD: &str = "The property list is not in a shape that this app reads.";

fn name_of(tag: &str) -> &str {
    tag.split_whitespace().next().unwrap_or_default()
}

fn tokens(text: &str) -> Result<Vec<Token<'_>>, String> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let Some(after) = rest.strip_prefix('<') else {
            let end = rest.find('<').unwrap_or(rest.len());
            out.push(Token::Text(&rest[..end]));
            rest = &rest[end..];
            continue;
        };
        if let Some(comment) = after.strip_prefix("!--") {
            let end = comment.find("-->").ok_or(BAD)?;
            rest = &comment[end + 3..];
            continue;
        }
        let end = after.find('>').ok_or(BAD)?;
        let tag = &after[..end];
        rest = &after[end + 1..];
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        out.push(if let Some(name) = tag.strip_prefix('/') {
            Token::Close(name.trim())
        } else if let Some(name) = tag.strip_suffix('/') {
            Token::Empty(name_of(name))
        } else {
            Token::Open(name_of(tag))
        });
    }
    Ok(out)
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';') else { break };
        let entity = &rest[1..end];
        let decoded = match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|n| n.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

struct Reader<'a> {
    tokens: Vec<Token<'a>>,
    at: usize,
}

impl<'a> Reader<'a> {
    fn skip_space(&mut self) {
        while matches!(self.tokens.get(self.at), Some(Token::Text(text)) if text.trim().is_empty())
        {
            self.at += 1;
        }
    }

    /// The next tag, with the text between tags that is only white space skipped.
    fn next_tag(&mut self) -> Option<Token<'a>> {
        self.skip_space();
        let token = *self.tokens.get(self.at)?;
        self.at += 1;
        Some(token)
    }

    /// The text up to the closing tag `name`.
    fn text_to_close(&mut self, name: &str) -> Result<String, String> {
        let mut text = String::new();
        loop {
            match self.tokens.get(self.at) {
                Some(Token::Text(part)) => text.push_str(part),
                Some(Token::Close(close)) if *close == name => {
                    self.at += 1;
                    return Ok(unescape(&text));
                }
                _ => return Err(BAD.into()),
            }
            self.at += 1;
        }
    }

    fn value(&mut self) -> Result<Value, String> {
        match self.next_tag().ok_or(BAD)? {
            Token::Empty("dict") => Ok(Value::Object(Map::new())),
            Token::Empty("array") => Ok(Value::Array(Vec::new())),
            Token::Empty("true") => Ok(Value::Bool(true)),
            Token::Empty("false") => Ok(Value::Bool(false)),
            Token::Empty("string" | "data" | "date") => Ok(Value::String(String::new())),
            Token::Open("dict") => {
                let mut map = Map::new();
                loop {
                    match self.next_tag().ok_or(BAD)? {
                        Token::Close("dict") => return Ok(Value::Object(map)),
                        Token::Open("key") => {
                            let key = self.text_to_close("key")?;
                            let value = self.value()?;
                            map.insert(key, value);
                        }
                        _ => return Err(BAD.into()),
                    }
                }
            }
            Token::Open("array") => {
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    if matches!(self.tokens.get(self.at), Some(Token::Close("array"))) {
                        self.at += 1;
                        return Ok(Value::Array(items));
                    }
                    items.push(self.value()?);
                }
            }
            Token::Open(kind @ ("string" | "data" | "date")) => {
                self.text_to_close(kind).map(Value::String)
            }
            Token::Open(kind @ ("integer" | "real")) => {
                let text = self.text_to_close(kind)?;
                let text = text.trim();
                let number = text
                    .parse::<i64>()
                    .ok()
                    .map(Number::from)
                    .or_else(|| text.parse::<f64>().ok().and_then(Number::from_f64))
                    .ok_or(BAD)?;
                Ok(Value::Number(number))
            }
            _ => Err(BAD.into()),
        }
    }
}

/// The JSON of the property list in `text`. Text before the `<plist` tag is skipped.
pub fn plist_to_json(text: &str) -> Result<Value, String> {
    let tokens = tokens(text)?;
    let mut reader = Reader { tokens, at: 0 };
    loop {
        match reader.tokens.get(reader.at) {
            Some(Token::Open("plist")) => {
                reader.at += 1;
                break;
            }
            Some(_) => reader.at += 1,
            None => return Err(BAD.into()),
        }
    }
    let value = reader.value()?;
    match reader.next_tag() {
        Some(Token::Close("plist")) => Ok(value),
        _ => Err(BAD.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_policy_reads_by_structure() {
        let text = "Getting global account policies\n<?xml version=\"1.0\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>a</key>\n\t<array>\n\t\t<dict>\n\t\t\t<key>policyContent</key>\n\t\t\t<string>x matches &apos;.{4,}+&apos; &amp; &lt;</string>\n\t\t\t<key>n</key><integer>7</integer><key>t</key><true/><key>e</key><dict/><key>z</key><array/>\n\t\t</dict>\n\t</array>\n</dict>\n</plist>\n";
        assert_eq!(
            plist_to_json(text),
            Ok(
                json!({"a": [{"policyContent": "x matches '.{4,}+' & <", "n": 7, "t": true, "e": {}, "z": []}]})
            )
        );
    }

    #[test]
    fn a_shape_that_is_not_read_is_an_error() {
        for bad in [
            "",
            "no tags",
            "<plist><dict><key>a</key></dict></plist>",
            "<plist><dict><string>a</string></dict></plist>",
            "<plist><dict></plist>",
            "<plist><array><string>a</array></plist>",
        ] {
            assert!(plist_to_json(bad).is_err(), "{bad}");
        }
    }
}
