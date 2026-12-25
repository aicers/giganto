//! Deletion of a sensor's records by time periods, and the periods stored
//! with a customer data deletion job.
//!
//! A sensor can belong to several customers one after the other under one
//! name, so a customer data deletion may name, for a sensor, the periods in
//! which it was the customer's. Only the records in them are deleted.

use anyhow::{Context, Result};
use rocksdb::{ColumnFamily, ReadOptions, WriteBatch};
use serde::{Deserialize, Serialize};

use super::{Database, key_prefix_range, timestamp_ranges};

/// The column family holding the sensors and periods of a customer data
/// deletion job, keyed like the job by the big-endian customer ID.
pub(crate) const SENSOR_DELETION_PERIODS_CF: &str = "sensor_deletion_periods";
/// The column family of a sensor's volume statistics, keyed by the sensor
/// name, the core and the time.
pub(crate) const STATISTICS_CF: &str = "statistics";

/// A time period in nanoseconds since the Unix epoch, from `start` up to but
/// not including `end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeletionPeriod {
    /// The first time in the period, `i64::MIN` when it reaches back to the
    /// earliest time.
    pub(crate) start: i64,
    /// The first time after the period, or `None` when the period goes on.
    pub(crate) end: Option<i64>,
}

/// A sensor and the periods whose records a customer data deletion deletes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SensorDeletionPeriods {
    sensor: String,
    periods: Vec<DeletionPeriod>,
}

impl SensorDeletionPeriods {
    /// Creates the deletion of `periods` of `sensor`, putting the periods in
    /// time order and joining those that touch or overlap, so that two lists
    /// covering the same times are equal.
    pub(crate) fn new(sensor: String, mut periods: Vec<DeletionPeriod>) -> Self {
        periods.sort_unstable_by_key(|period| period.start);
        let mut joined: Vec<DeletionPeriod> = Vec::with_capacity(periods.len());
        for period in periods {
            match joined.last_mut() {
                Some(last) if last.end.is_none_or(|end| period.start <= end) => {
                    last.end = last.end.zip(period.end).map(|(a, b)| a.max(b));
                }
                _ => joined.push(period),
            }
        }
        Self {
            sensor,
            periods: joined,
        }
    }

    /// Returns the name of the sensor.
    pub(crate) fn sensor(&self) -> &str {
        &self.sensor
    }

    /// Returns the periods in time order, none touching another.
    pub(crate) fn periods(&self) -> &[DeletionPeriod] {
        &self.periods
    }

    /// Returns whether the last period has no end.
    pub(crate) fn goes_on(&self) -> bool {
        self.periods
            .last()
            .is_some_and(|period| period.end.is_none())
    }

    /// Ends a last period without an end at `time`, dropping it when it
    /// starts no earlier. No period is left without an end.
    pub(crate) fn end_at(&mut self, time: i64) {
        if let Some(last) = self.periods.last_mut()
            && last.end.is_none()
        {
            if last.start < time {
                last.end = Some(time);
            } else {
                self.periods.pop();
            }
        }
    }
}

/// The sensors and periods stored with a customer data deletion job.
///
/// The periods stay as requested, because a retry has to name the same ones.
/// Where a restart made those without an end stop is kept beside them, so
/// that no later attempt at the job deletes beyond it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct JobSensorPeriods {
    requested: Vec<SensorDeletionPeriods>,
    /// The time at which periods without an end stop, once a restart has
    /// interrupted the job.
    open_end: Option<i64>,
}

impl From<Vec<SensorDeletionPeriods>> for JobSensorPeriods {
    fn from(requested: Vec<SensorDeletionPeriods>) -> Self {
        Self {
            requested,
            open_end: None,
        }
    }
}

impl JobSensorPeriods {
    /// Returns the sensors and periods as they were requested.
    pub(crate) fn requested(&self) -> &[SensorDeletionPeriods] {
        &self.requested
    }

    /// Returns the sensors and periods to delete: those requested, with the
    /// periods without an end stopped where a restart made them stop.
    pub(crate) fn to_delete(&self) -> Vec<SensorDeletionPeriods> {
        let mut targets = self.requested.clone();
        if let Some(time) = self.open_end {
            for target in &mut targets {
                target.end_at(time);
            }
        }
        targets
    }
}

impl Database {
    /// Deletes the records of `target`'s sensor in its periods from
    /// `cf_names`, by the time that follows the name in the key, and from the
    /// `statistics` of every core of the sensor.
    ///
    /// Everything goes in one write. Apart from one seek per core to list the
    /// cores, no record is read, and records outside the periods stay as they
    /// are.
    ///
    /// # Errors
    ///
    /// Returns an error if a column family cannot be accessed, the cores
    /// cannot be read or the write fails.
    pub(crate) fn delete_sensor_periods(
        &self,
        target: &SensorDeletionPeriods,
        cf_names: &[&str],
    ) -> Result<()> {
        let delete = |batch: &mut WriteBatch, cf: &ColumnFamily, prefix: &[u8]| {
            for period in target.periods() {
                for (from, to) in timestamp_ranges(prefix, period.start, period.end) {
                    batch.delete_range_cf(cf, from, to);
                }
            }
        };

        let (prefix, _) = key_prefix_range(target.sensor());
        let mut batch = WriteBatch::default();
        for cf_name in cf_names {
            delete(&mut batch, self.get_cf_handle(cf_name)?, &prefix);
        }

        let statistics = self.get_cf_handle(STATISTICS_CF)?;
        let cores = self
            .statistics_store()?
            .statistics_cores(target.sensor())
            .context("cannot list the cores of the statistics")?;
        for core in cores {
            let mut core_prefix = prefix.clone();
            core_prefix.extend_from_slice(&core.to_be_bytes());
            core_prefix.push(0x00);
            delete(&mut batch, statistics, &core_prefix);
        }
        self.db.write(batch)?;
        Ok(())
    }

    /// Returns whether any column family of `cf_names` holds a record of
    /// `sensor`, reading at most one record of each.
    ///
    /// # Errors
    ///
    /// Returns an error if a column family cannot be accessed or read.
    pub(crate) fn holds_sensor_records(&self, sensor: &str, cf_names: &[&str]) -> Result<bool> {
        let (from, to) = key_prefix_range(sensor);
        for cf_name in cf_names {
            let mut read_options = ReadOptions::default();
            read_options.set_iterate_upper_bound(to.clone());
            let mut iter = self
                .db
                .raw_iterator_cf_opt(self.get_cf_handle(cf_name)?, read_options);
            iter.seek(&from);
            if iter.valid() {
                return Ok(true);
            }
            iter.status()
                .with_context(|| format!("cannot read the {cf_name} records of {sensor}"))?;
        }
        Ok(false)
    }

    /// Returns the sensors and periods stored with customer `customer_id`'s
    /// data deletion job, none when the job names no periods.
    ///
    /// # Errors
    ///
    /// Returns an error if the column family cannot be read or the value
    /// cannot be decoded.
    pub(crate) fn sensor_deletion_periods(&self, customer_id: u32) -> Result<JobSensorPeriods> {
        let cf = self.get_cf_handle(SENSOR_DELETION_PERIODS_CF)?;
        self.db
            .get_pinned_cf(cf, customer_id.to_be_bytes())
            .context("cannot read the sensor periods of the customer deletion jobs")?
            .map_or_else(
                || Ok(JobSensorPeriods::default()),
                |value| {
                    bincode::deserialize(&value).with_context(|| {
                        format!("invalid sensor periods of customer {customer_id}'s deletion job")
                    })
                },
            )
    }

    /// Stores `periods` as the sensors and periods of customer
    /// `customer_id`'s data deletion job, replacing any stored; naming no
    /// sensor leaves none stored.
    ///
    /// # Errors
    ///
    /// Returns an error if the column family cannot be written.
    pub(crate) fn set_sensor_deletion_periods(
        &self,
        customer_id: u32,
        periods: &JobSensorPeriods,
    ) -> Result<()> {
        let cf = self.get_cf_handle(SENSOR_DELETION_PERIODS_CF)?;
        let key = customer_id.to_be_bytes();
        if periods.requested.is_empty() {
            self.db.delete_cf(cf, key)
        } else {
            let value = bincode::serialize(periods)
                .context("cannot serialize the sensor periods of a customer deletion job")?;
            self.db.put_cf(cf, key, value)
        }
        .context("cannot write the sensor periods of a customer deletion job")
    }

    /// Returns the sensors and periods that customer `customer_id`'s data
    /// deletion job, interrupted by a restart, still has to delete.
    ///
    /// A period without an end stops at the job's `requested_at`, because the
    /// name can have been given to another customer's sensor since. That time
    /// is stored before this returns, so a retry of the job, whose own
    /// `requested_at` is later, stops there too; one stored by an earlier
    /// restart is kept.
    ///
    /// # Errors
    ///
    /// Returns an error if the periods cannot be read or the time cannot be
    /// stored.
    pub(crate) fn resume_sensor_deletion_periods(
        &self,
        customer_id: u32,
        requested_at: i64,
    ) -> Result<Vec<SensorDeletionPeriods>> {
        let mut periods = self.sensor_deletion_periods(customer_id)?;
        if periods.open_end.is_none()
            && periods.requested.iter().any(SensorDeletionPeriods::goes_on)
        {
            periods.open_end = Some(requested_at);
            self.set_sensor_deletion_periods(customer_id, &periods)?;
        }
        Ok(periods.to_delete())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::storage::{DbOptions, StorageKey};

    const TIMES: [i64; 9] = [
        i64::MIN,
        i64::MIN + 1,
        -2,
        -1,
        0,
        1,
        2,
        i64::MAX - 1,
        i64::MAX,
    ];

    fn open() -> (TempDir, Database) {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(dir.path(), &DbOptions::default()).expect("open");
        (dir, db)
    }

    fn period(start: i64, end: Option<i64>) -> DeletionPeriod {
        DeletionPeriod { start, end }
    }

    fn target(sensor: &str, periods: &[(i64, Option<i64>)]) -> SensorDeletionPeriods {
        SensorDeletionPeriods::new(
            sensor.to_string(),
            periods.iter().map(|&(s, e)| period(s, e)).collect(),
        )
    }

    fn statistics_key(sensor: &str, core: u32, timestamp: i64) -> Vec<u8> {
        StorageKey::builder()
            .start_key(sensor)
            .mid_key(Some(core.to_be_bytes().to_vec()))
            .end_key(timestamp)
            .build()
            .key()
    }

    #[test]
    fn a_period_is_split_at_zero_and_at_both_ends_of_time() {
        let prefix = b"s1\x00";
        let key = |timestamp: i64| [prefix.as_slice(), &timestamp.to_be_bytes()].concat();
        let after_last = b"s1\x01".to_vec();
        let ranges = |start, end| timestamp_ranges(prefix, start, end);

        assert_eq!(
            ranges(i64::MIN, None),
            [(key(0), key(i64::MIN)), (key(i64::MIN), after_last.clone())]
        );
        assert_eq!(ranges(5, None), [(key(5), key(i64::MIN))]);
        assert_eq!(ranges(i64::MAX, None), [(key(i64::MAX), key(i64::MIN))]);
        assert_eq!(ranges(0, Some(i64::MAX)), [(key(0), key(i64::MAX))]);
        assert_eq!(ranges(-5, Some(0)), [(key(-5), after_last.clone())]);
        assert_eq!(
            ranges(-5, Some(5)),
            [(key(0), key(5)), (key(-5), after_last)]
        );
        assert_eq!(ranges(-5, Some(-1)), [(key(-5), key(-1))]);
        assert_eq!(
            ranges(i64::MIN, Some(i64::MIN + 1)),
            [(key(i64::MIN), key(i64::MIN + 1))]
        );

        // Whatever the period, a key is in a range exactly when its time is
        // in the period, with or without a suffix after the time.
        for start in TIMES {
            for end in TIMES.into_iter().map(Some).chain([None]) {
                let ranges = ranges(start, end);
                for time in TIMES {
                    for suffix in [&[][..], &[0x00], &[0xFF; 9]] {
                        let key = [&key(time), suffix].concat();
                        assert_eq!(
                            ranges.iter().any(|(from, to)| *from <= key && key < *to),
                            start <= time && end.is_none_or(|end| time < end),
                            "{time} in {start}..{end:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn periods_that_touch_or_overlap_are_joined() {
        let joined = |periods: &[(i64, Option<i64>)]| target("s1", periods).periods().to_vec();
        assert_eq!(
            joined(&[(40, Some(50)), (10, Some(20)), (20, Some(30))]),
            [period(10, Some(30)), period(40, Some(50))]
        );
        assert_eq!(
            joined(&[(10, Some(50)), (20, Some(30))]),
            [period(10, Some(50))]
        );
        assert_eq!(joined(&[(10, None), (20, Some(30))]), [period(10, None)]);
        assert_eq!(joined(&[(20, None), (10, Some(20))]), [period(10, None)]);
        assert_eq!(
            joined(&[(20, None), (10, Some(19))]),
            [period(10, Some(19)), period(20, None)]
        );
    }

    #[test]
    fn only_a_last_period_without_an_end_is_ended() {
        for (periods, expected) in [
            (
                &[(1, Some(2)), (5, None)][..],
                &[(1, Some(2)), (5, Some(9))][..],
            ),
            (&[(1, Some(2)), (9, None)], &[(1, Some(2))]),
            (&[(10, None)], &[]),
            (&[(1, Some(20))], &[(1, Some(20))]),
        ] {
            let mut ended = target("s1", periods);
            ended.end_at(9);
            assert_eq!(ended, target("s1", expected));
            assert!(!ended.goes_on());
        }
        assert!(target("s1", &[(1, Some(2)), (5, None)]).goes_on());
    }

    #[test]
    fn a_jobs_periods_are_stored_replaced_and_forgotten() {
        let (dir, db) = open();
        let first = target("s1", &[(i64::MIN, Some(-1)), (3, None)]);
        let second = target("s2", &[(1, Some(2))]);
        let both = JobSensorPeriods::from(vec![first, second.clone()]);
        let one = JobSensorPeriods::from(vec![second]);
        let none = JobSensorPeriods::default();
        assert_eq!(db.sensor_deletion_periods(7).unwrap(), none);
        db.set_sensor_deletion_periods(7, &both).unwrap();
        db.shutdown().unwrap();
        drop(db);

        let db = Database::open(dir.path(), &DbOptions::default()).expect("reopen");
        assert_eq!(db.sensor_deletion_periods(7).unwrap(), both);
        assert_eq!(db.sensor_deletion_periods(8).unwrap(), none);
        db.set_sensor_deletion_periods(7, &one).unwrap();
        assert_eq!(db.sensor_deletion_periods(7).unwrap(), one);
        db.set_sensor_deletion_periods(7, &none).unwrap();
        assert_eq!(db.sensor_deletion_periods(7).unwrap(), none);

        db.put_cf_for_test(SENSOR_DELETION_PERIODS_CF, &9_u32.to_be_bytes(), &[1])
            .unwrap();
        assert!(db.sensor_deletion_periods(9).is_err());
        assert!(db.resume_sensor_deletion_periods(9, 1).is_err());
    }

    #[test]
    fn the_first_restart_decides_where_open_periods_stop() {
        let (_dir, db) = open();
        let requested = vec![target("s1", &[(3, None)]), target("s2", &[(1, Some(20))])];
        let stopped = [
            target("s1", &[(3, Some(9))]),
            target("s2", &[(1, Some(20))]),
        ];
        let periods = JobSensorPeriods::from(requested.clone());
        assert_eq!(periods.to_delete(), requested);
        db.set_sensor_deletion_periods(7, &periods).unwrap();
        // A retry in between has moved the job's request time on.
        for requested_at in [9, 15] {
            assert_eq!(
                db.resume_sensor_deletion_periods(7, requested_at).unwrap(),
                stopped
            );
            let stored = db.sensor_deletion_periods(7).unwrap();
            assert_eq!(stored.requested(), requested);
            assert_eq!(stored.to_delete(), stopped);
        }

        // Nothing is stored for a job without a period to stop.
        let ended = JobSensorPeriods::from(requested[1..].to_vec());
        db.set_sensor_deletion_periods(8, &ended).unwrap();
        assert_eq!(
            db.resume_sensor_deletion_periods(8, 9).unwrap(),
            requested[1..]
        );
        assert_eq!(db.sensor_deletion_periods(8).unwrap(), ended);
        assert_eq!(db.resume_sensor_deletion_periods(9, 9).unwrap(), []);
        assert_eq!(
            db.sensor_deletion_periods(9).unwrap(),
            JobSensorPeriods::default()
        );
    }

    #[test]
    fn statistics_are_deleted_by_the_periods_of_every_core() {
        let (_dir, db) = open();
        // Some hold zero bytes, or look like a shorter core and its separator.
        let cores = [0, 1, 256, 0x0100_0001, u32::MAX];
        let outside_only = 0x0001_0000;
        for sensor in ["s1", "s", "s10", "s1.a"] {
            for core in cores {
                for time in TIMES.into_iter().chain([10, 20, 30]) {
                    let key = statistics_key(sensor, core, time);
                    db.put_cf_for_test(STATISTICS_CF, &key, &time.to_be_bytes())
                        .unwrap();
                }
            }
            let key = statistics_key(sensor, outside_only, 30);
            db.put_cf_for_test(STATISTICS_CF, &key, b"outside").unwrap();
        }
        let mut expected = db.entries_for_test(STATISTICS_CF).unwrap();
        expected.retain(|(key, _)| {
            !cores.iter().any(|&core| {
                [-2, -1, 20, i64::MAX]
                    .iter()
                    .any(|&time| *key == statistics_key("s1", core, time))
            })
        });

        let periods = target("s1", &[(-2, Some(0)), (20, Some(30)), (i64::MAX, None)]);
        for _ in 0..2 {
            db.delete_sensor_periods(&periods, &[]).unwrap();
            assert_eq!(db.entries_for_test(STATISTICS_CF).unwrap(), expected);
        }

        db.delete_sensor_periods(&target("s1", &[(i64::MIN, None)]), &[])
            .unwrap();
        expected.retain(|(key, _)| !key.starts_with(b"s1\x00"));
        assert_eq!(db.entries_for_test(STATISTICS_CF).unwrap(), expected);
        assert!(!db.holds_sensor_records("s1", &[STATISTICS_CF]).unwrap());
        assert!(db.holds_sensor_records("s10", &[STATISTICS_CF]).unwrap());
    }

    #[test]
    fn a_deletion_by_periods_does_not_read_every_record() {
        use rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel, set_perf_stats};

        let (_dir, db) = open();
        let cores = [3, 70_000];
        for time in 0_i64..500 {
            let key = [b"s1\x00".as_slice(), &time.to_be_bytes()].concat();
            db.put_cf_for_test("conn", &key, b"").unwrap();
            for core in cores {
                db.put_cf_for_test(STATISTICS_CF, &statistics_key("s1", core, time), b"")
                    .unwrap();
            }
        }
        let families = ["conn", STATISTICS_CF];
        // Both the level and the counters are local to this thread.
        set_perf_stats(PerfStatsLevel::EnableCount);
        let mut perf = PerfContext::default();
        perf.reset();
        db.delete_sensor_periods(&target("s1", &[(100, Some(200))]), &["conn"])
            .unwrap();
        assert!(db.holds_sensor_records("s1", &families).unwrap());
        let read = perf.metric(PerfMetric::InternalKeySkippedCount);
        set_perf_stats(PerfStatsLevel::Disable);

        assert!(read <= 4, "stepped over {read} records");
        assert_eq!(db.entries_for_test("conn").unwrap().len(), 400);
        assert_eq!(db.entries_for_test(STATISTICS_CF).unwrap().len(), 800);
    }

    #[test]
    fn a_family_that_cannot_be_read_is_an_error_not_an_empty_one() {
        let (_dir, db) = open();
        db.put_cf_for_test("conn", b"s1\x00record", b"value")
            .unwrap();
        db.corrupt_cf_for_test("conn").unwrap();
        assert!(db.holds_sensor_records("s1", &["dns", "conn"]).is_err());
    }
}
