use jiff::{Timestamp, tz::TimeZone};
use ratatui::{
    style::{Color, Style},
    text::Line,
};
use serde::{Deserialize, Serialize};
use textwrap::Options;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub enum ChatEffect {
    Ballons,
    Confetti,
    #[default]
    System,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub enum ChatMessageType {
    Inbound,
    Outbound,
    #[default]
    Error,
    Effect {
        effect: ChatEffect,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ChatMessage {
    pub _type: ChatMessageType,
    pub message: String,
    /// When the message was recorded. Saved as RFC 3339 in UTC (`…Z`); state
    /// files written while this was a chrono `DateTime<Local>` carry the local
    /// offset (`…+01:00`) and still read, as the same instant.
    pub timestamp: Timestamp,
}

impl ChatMessage {
    /// The timestamp in the system's time zone, as the chat shows it.
    fn local_time(&self) -> impl std::fmt::Display {
        self.timestamp
            .to_zoned(TimeZone::system())
            .strftime("%Y-%m-%d %H:%M:%S")
    }

    pub fn new(_type: ChatMessageType, message: String) -> Self {
        Self {
            _type,
            message,
            timestamp: Timestamp::now(),
        }
    }
    // (2025-02-01 20:17:27: << )
    pub fn render(&'_ self, width: usize) -> Vec<Line<'_>> {
        let mut lines: Vec<Line> = Vec::new();
        match &self._type {
            ChatMessageType::Inbound => {
                let initial_indent = format!("{}: >> ", self.local_time());
                let options = Options::new(width - 24)
                    .initial_indent(&initial_indent)
                    .subsequent_indent("                        ");

                let l = textwrap::wrap(&self.message, options);
                for line in l {
                    if line.trim().is_empty() {
                        continue;
                    }

                    lines.push(Line::styled(
                        line.trim_end().to_string(),
                        Style::default().fg(Color::Blue).bold(),
                    ));
                }
            }
            ChatMessageType::Outbound => lines.push(Line::styled(
                format!("{}: << {}", self.local_time(), self.message),
                Style::default().italic().fg(Color::LightBlue),
            )),
            ChatMessageType::Error => lines.push(Line::styled(
                format!("{}: ERROR: {}", self.local_time(), self.message),
                Style::default().red(),
            )),
            ChatMessageType::Effect { effect } => match effect {
                ChatEffect::Ballons => lines.push(Line::styled(
                    format!(
                        "{}: << EFFECT:  You received some balloons!!! ",
                        self.local_time()
                    ),
                    Style::default().fg(Color::LightGreen),
                )),
                ChatEffect::Confetti => lines.push(Line::styled(
                    format!(
                        "{}: << EFFECT:  You received some confetti!!! ",
                        self.local_time()
                    ),
                    Style::default().fg(Color::LightGreen),
                )),
                ChatEffect::System => lines.push(Line::styled(
                    format!("{}: System Message: {}", self.local_time(), self.message),
                    Style::default().fg(Color::Yellow),
                )),
            },
        }

        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A state file written while `timestamp` was a chrono `DateTime<Local>`
    /// carries the local offset and nanoseconds; it must still load, as the
    /// same instant.
    #[test]
    fn a_message_saved_by_the_chrono_build_still_loads() {
        let saved = r#"{"_type":"Inbound","message":"hi","timestamp":"2025-02-01T20:17:27.123456789+01:00"}"#;
        let message: ChatMessage = serde_json::from_str(saved).unwrap();
        assert_eq!(
            message.timestamp,
            "2025-02-01T19:17:27.123456789Z"
                .parse::<Timestamp>()
                .unwrap()
        );

        let whole_seconds =
            r#"{"_type":"Outbound","message":"hi","timestamp":"2025-02-01T20:17:27-05:00"}"#;
        let message: ChatMessage = serde_json::from_str(whole_seconds).unwrap();
        assert_eq!(message.timestamp.as_second(), 1_738_459_047);
    }

    #[test]
    fn a_message_saves_its_timestamp_as_rfc3339_utc() {
        let message = ChatMessage {
            _type: ChatMessageType::Inbound,
            message: "hi".into(),
            timestamp: "2025-02-01T19:17:27Z".parse().unwrap(),
        };
        let saved = serde_json::to_value(&message).unwrap();
        assert_eq!(saved["timestamp"], "2025-02-01T19:17:27Z");
    }
}
