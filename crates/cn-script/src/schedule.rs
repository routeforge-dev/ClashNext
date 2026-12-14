//! Five-field numeric cron schedules: minute hour day-of-month month day-of-week.
//!
//! Each field accepts comma-separated numbers, inclusive ascending ranges, and
//! `*`. A range or `*` may have a positive decimal step, anchored at its lower
//! bound. For example, `1-9/3` selects 1, 4, 7. A step larger than the span
//! selects only the first value. Bare `n/s`, names, macros and wraparound
//! ranges are not accepted. Numbers are unsigned ASCII decimal (u32).
//!
//! Sunday is 0 or 7. Expand weekday ranges and steps on 0..=7 before merging
//! the two Sunday values: `5-7` means Friday through Sunday.
//!
//! Traditional Vixie-style day matching uses a lexical flag: if either day
//! field starts with `*`, BOTH day fields must match. Otherwise EITHER can
//! match. Thus `*/2` in day-of-month combined with `1` in day-of-week means
//! odd-numbered Mondays, while `1-31/2` combined with `1` means odd-numbered
//! dates OR Mondays. A later `*` in a list does not set the leading-star flag.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    require_both_days: bool,
}

impl Schedule {
    /// Parse exactly five fields separated by ASCII whitespace.
    pub fn parse(expression: &str) -> Result<Self, String> {
        let mut fields = expression.split_ascii_whitespace();
        let [Some(min), Some(hour), Some(dom), Some(month), Some(dow), None] = [
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ] else {
            return Err("expected exactly five cron fields".to_owned());
        };

        let minutes = parse_field(min, 0, 59).map_err(|e| format!("minute: {e}"))?;
        let hours = parse_field(hour, 0, 23).map_err(|e| format!("hour: {e}"))?;
        let days = parse_field(dom, 1, 31).map_err(|e| format!("day-of-month: {e}"))?;
        let months = parse_field(month, 1, 12).map_err(|e| format!("month: {e}"))?;
        let mut weekdays = parse_field(dow, 0, 7).map_err(|e| format!("day-of-week: {e}"))?;

        if weekdays & (1u64 << 7) != 0 {
            weekdays |= 1;
            weekdays &= !(1u64 << 7);
        }

        Ok(Self {
            minutes,
            hours,
            days,
            months,
            weekdays,
            require_both_days: dom.starts_with('*') || dow.starts_with('*'),
        })
    }

    /// Invalid tuples never match, even when one day field would satisfy OR.
    /// Without a year, February 29 is possible and the weekday is supplied
    /// by the caller, not recalculated from the calendar date.
    pub fn matches(&self, minute: u8, hour: u8, day: u8, month: u8, weekday: u8) -> bool {
        let last_day = match month {
            2 => 29,
            4 | 6 | 9 | 11 => 30,
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            _ => return false,
        };
        if minute > 59 || hour > 23 || day == 0 || day > last_day || weekday > 7 {
            return false;
        }

        if !contains(self.minutes, minute)
            || !contains(self.hours, hour)
            || !contains(self.months, month)
        {
            return false;
        }

        let dom = contains(self.days, day);
        let dow = contains(self.weekdays, weekday % 7);
        if self.require_both_days {
            dom && dow
        } else {
            dom || dow
        }
    }
}

fn contains(mask: u64, value: u8) -> bool {
    mask & (1u64 << value) != 0
}

fn number(s: &str, low: u32, high: u32) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("expected unsigned decimal number, got {s:?}"));
    }
    let value = s
        .parse::<u32>()
        .map_err(|_| format!("number too large: {s:?}"))?;
    if !(low..=high).contains(&value) {
        return Err(format!("{value} is outside {low}..={high}"));
    }
    Ok(value)
}

fn parse_field(field: &str, low: u32, high: u32) -> Result<u64, String> {
    let mut mask = 0u64;
    for item in field.split(',') {
        if item.is_empty() {
            return Err("empty list item".to_owned());
        }
        let (base, step) = match item.split_once('/') {
            Some((base, raw_step)) => (base, number(raw_step, 1, u32::MAX)?),
            None => (item, 1),
        };
        let (start, end) = if base == "*" {
            (low, high)
        } else if let Some((left, right)) = base.split_once('-') {
            let start = number(left, low, high)?;
            let end = number(right, low, high)?;
            if start > end {
                return Err(format!("descending range: {base:?}"));
            }
            (start, end)
        } else {
            if base != item {
                return Err(format!("step requires '*' or a range: {item:?}"));
            }
            let value = number(base, low, high)?;
            (value, value)
        };

        // At most 60 iterations per item; never add a large step to a value.
        for value in start..=end {
            if (value - start) % step == 0 {
                mask |= 1u64 << value;
            }
        }
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::Schedule;

    fn parse(s: &str) -> Schedule {
        Schedule::parse(s).unwrap()
    }

    #[test]
    fn field_count_and_numeric_syntax() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "@daily",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 0 *",
            "* * * 13 *",
            "* * * * 8",
            "* * * * MON",
            "+1 * * * *",
            "-1 * * * *",
            "1, * * * *",
            ",1 * * * *",
            "1,,2 * * * *",
            "1- * * * *",
            "3-2 * * * *",
            "1-2-3 * * * *",
            "1-60 * * * *",
            "*/0 * * * *",
            "*/ * * * *",
            "*/2/3 * * * *",
            "3/2 * * * *",
            "*/4294967296 * * * *",
            "* * * * 6-0",
        ] {
            assert!(Schedule::parse(bad).is_err(), "accepted {bad:?}");
        }
        assert!(parse("  00\t0  1 1 *  ").matches(0, 0, 1, 1, 0));
        assert!(parse("59 23 31 12 *").matches(59, 23, 31, 12, 6));
    }

    #[test]
    fn ranges_steps_lists_and_boundaries() {
        let s = parse("1-9/3,7,59 0,23 * */3 *");
        for minute in 0..=59 {
            assert_eq!(
                s.matches(minute, 23, 1, 10, 2),
                [1, 4, 7, 59].contains(&minute)
            );
        }
        assert!(s.matches(1, 0, 1, 1, 0));
        assert!(!s.matches(1, 1, 1, 1, 0));
        assert!(!s.matches(1, 0, 1, 12, 0));
        let large = parse("1-59/4294967295 * * * *");
        assert!(large.matches(1, 0, 1, 1, 0));
        assert!(!large.matches(2, 0, 1, 1, 0));
    }

    #[test]
    fn sunday_alias_is_applied_after_expansion() {
        for expr in ["* * * * 0", "* * * * 7", "* * * * 5-7/2"] {
            let s = parse(expr);
            assert!(s.matches(0, 0, 1, 1, 0));
            assert!(s.matches(0, 0, 1, 1, 7));
            assert!(!s.matches(0, 0, 1, 1, 6));
        }
        assert!(parse("* * * * 5-7/2").matches(0, 0, 1, 1, 5));
    }

    #[test]
    fn day_fields_use_leading_star_not_mask_equality() {
        let both = parse("* * */2 * 1");
        let either = parse("* * 1-31/2 * 1");
        assert!(both.matches(0, 0, 3, 1, 1));
        for (day, weekday) in [(2, 1), (3, 2)] {
            assert!(!both.matches(0, 0, day, 1, weekday));
            assert!(either.matches(0, 0, day, 1, weekday));
        }
        assert!(!either.matches(0, 0, 2, 1, 2));
        assert!(!parse("* * 1 * *").matches(0, 0, 2, 1, 1));
        assert!(!parse("* * *,1 * 1").matches(0, 0, 2, 1, 2));
        assert!(parse("* * 1,* * 1").matches(0, 0, 2, 1, 2));
    }

    #[test]
    fn impossible_tuples_are_rejected_before_day_matching() {
        let s = parse("* * * * *");
        assert!(s.matches(59, 23, 29, 2, 7));
        for (min, hour, day, month, dow) in [
            (60, 0, 1, 1, 0),
            (0, 24, 1, 1, 0),
            (0, 0, 0, 1, 0),
            (0, 0, 32, 1, 0),
            (0, 0, 30, 2, 0),
            (0, 0, 31, 4, 0),
            (0, 0, 1, 0, 0),
            (0, 0, 1, 13, 0),
            (0, 0, 1, 1, 8),
            (255, 255, 255, 255, 255),
        ] {
            assert!(!s.matches(min, hour, day, month, dow));
        }
        assert!(!parse("* * 31 * 1").matches(0, 0, 31, 4, 1));
    }
}
