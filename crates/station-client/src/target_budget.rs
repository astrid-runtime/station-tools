use crate::Error;
use astrid_station_tuf::VerifiedStation;
use std::collections::BTreeSet;

/// Checked accounting for the authenticated TUF target payload set.
///
/// TUF target metadata supplies the complete expected payload size before any target body is
/// read.  Callers preflight that total, then charge bytes returned by each target exactly once.
/// The set prevents repeated reads of one target from inflating the charged total.
#[derive(Debug)]
pub(crate) struct TargetBudget {
    limit: u64,
    expected: u64,
    actual: u64,
    charged: BTreeSet<String>,
}

impl TargetBudget {
    /// Preflight every authenticated target length before materializing target bodies.
    pub(crate) fn new(verified: &VerifiedStation, limit: u64) -> Result<Self, Error> {
        let expected = checked_total(
            verified
                .targets()
                .signed
                .targets
                .values()
                .map(|target| target.length),
            limit,
        )?;
        Ok(Self::from_expected(expected, limit))
    }

    /// Preflight a target-length iterator, primarily for authenticated cache witnesses.
    pub(crate) fn from_lengths<I>(lengths: I, limit: u64) -> Result<Self, Error>
    where
        I: IntoIterator<Item = u64>,
    {
        let expected = checked_total(lengths, limit)?;
        Ok(Self::from_expected(expected, limit))
    }

    fn from_expected(expected: u64, limit: u64) -> Self {
        Self {
            limit,
            expected,
            actual: 0,
            charged: BTreeSet::new(),
        }
    }

    /// Charge one returned target body, counting each target path once.
    pub(crate) fn charge(&mut self, path: &str, size: u64) -> Result<(), Error> {
        if !self.charged.insert(path.to_owned()) {
            return Ok(());
        }
        self.actual = self
            .actual
            .checked_add(size)
            .ok_or_else(|| target_set_error(u64::MAX, self.limit))?;
        if self.actual > self.limit {
            return Err(target_set_error(self.actual, self.limit));
        }
        Ok(())
    }

    /// Assert that the charged body bytes remain consistent with the metadata preflight.
    pub(crate) fn finish(&self) -> Result<(), Error> {
        if self.actual > self.expected {
            return Err(target_set_error(self.actual, self.limit));
        }
        Ok(())
    }
}

fn checked_total<I>(lengths: I, limit: u64) -> Result<u64, Error>
where
    I: IntoIterator<Item = u64>,
{
    let mut total = 0_u64;
    for length in lengths {
        total = total
            .checked_add(length)
            .ok_or_else(|| target_set_error(u64::MAX, limit))?;
        if total > limit {
            return Err(target_set_error(total, limit));
        }
    }
    Ok(total)
}

fn target_set_error(size: u64, limit: u64) -> Error {
    Error::TargetSetTooLarge { size, limit }
}

#[cfg(test)]
mod tests {
    use super::checked_total;
    use crate::Error;

    #[test]
    fn checked_total_rejects_integer_overflow() {
        assert!(matches!(
            checked_total([u64::MAX, 1], u64::MAX),
            Err(Error::TargetSetTooLarge {
                size: u64::MAX,
                limit: u64::MAX
            })
        ));
    }
}
