use std::time::Duration;

use phantom::{AltSvcBrokenBackoff, AltSvcRace, AltSvcRttDelay};
use pyo3::{
    prelude::*,
    types::{PyFloat, PyInt},
};

use crate::error;

use super::{capacity, duration};

#[derive(FromPyObject)]
struct RaceFields<'py> {
    origin_delay: Bound<'py, PyAny>,
    alternative_setup_limit: Bound<'py, PyAny>,
    max_alternatives: Bound<'py, PyAny>,
    broken_backoff_initial: Bound<'py, PyAny>,
    broken_backoff_maximum: Bound<'py, PyAny>,
}

#[derive(FromPyObject)]
struct RttFields<'py> {
    capacity: Bound<'py, PyAny>,
    max_age: Bound<'py, PyAny>,
    additional_delay: Bound<'py, PyAny>,
}

pub(super) fn parse(value: &Bound<'_, PyAny>) -> PyResult<AltSvcRace> {
    let fields = value
        .extract::<RaceFields<'_>>()
        .map_err(|_| error::input("invalid_alt_svc_race"))?;
    let limit = duration(
        &fields.alternative_setup_limit,
        "invalid_alt_svc_alternative_setup_limit",
    )?;
    let maximum = capacity(&fields.max_alternatives, "invalid_alt_svc_max_alternatives")?;
    if maximum.get() > 3 {
        return Err(error::input("invalid_alt_svc_max_alternatives"));
    }
    let initial = duration(
        &fields.broken_backoff_initial,
        "invalid_alt_svc_broken_backoff_initial",
    )?;
    let backoff_maximum = duration(
        &fields.broken_backoff_maximum,
        "invalid_alt_svc_broken_backoff_maximum",
    )?;
    let backoff = AltSvcBrokenBackoff::new(initial, backoff_maximum)
        .map_err(|_| error::input("invalid_alt_svc_broken_backoff"))?;
    let delay = &fields.origin_delay;
    let race = if delay.cast_exact::<PyInt>().is_ok() || delay.cast_exact::<PyFloat>().is_ok() {
        AltSvcRace::new(duration(delay, "invalid_alt_svc_origin_delay")?, backoff)
    } else {
        AltSvcRace::new(Duration::ZERO, backoff).with_rtt_delay(rtt_delay(delay)?)
    };
    Ok(race
        .with_alternative_setup_limit(limit)
        .with_max_alternatives(maximum))
}

fn rtt_delay(value: &Bound<'_, PyAny>) -> PyResult<AltSvcRttDelay> {
    let fields = value
        .extract::<RttFields<'_>>()
        .map_err(|_| error::input("invalid_alt_svc_origin_delay"))?;
    let maximum = capacity(&fields.capacity, "invalid_alt_svc_rtt_capacity")?;
    let max_age = duration(&fields.max_age, "invalid_alt_svc_rtt_max_age")?;
    if max_age.is_zero() {
        return Err(error::input("invalid_alt_svc_rtt_max_age"));
    }
    let additional = duration(
        &fields.additional_delay,
        "invalid_alt_svc_rtt_additional_delay",
    )?;
    Ok(AltSvcRttDelay::new(maximum, max_age).with_additional_delay(additional))
}

#[cfg(test)]
mod tests {
    use phantom::AltSvcOriginDelay;

    use super::*;

    #[test]
    fn fixed_and_rtt_delays_and_race_limits_reach_core_types() -> PyResult<()> {
        Python::initialize();
        let (fixed, measured) = Python::attach(|py| {
            let namespace = py.import("types")?.getattr("SimpleNamespace")?;
            let scope = pyo3::types::PyDict::new(py);
            scope.set_item("Settings", namespace)?;
            py.run(
                c"def race(delay):
    return Settings(origin_delay=delay, alternative_setup_limit=1.25, max_alternatives=3,
        broken_backoff_initial=3, broken_backoff_maximum=720)
fixed = race(0.25)
measured = race(Settings(capacity=2, max_age=60, additional_delay=0.125))
",
                Some(&scope),
                None,
            )?;
            let fixed = parse(&py.eval(c"fixed", Some(&scope), None)?)?;
            let measured = parse(&py.eval(c"measured", Some(&scope), None)?)?;
            Ok::<_, PyErr>((fixed, measured))
        })?;
        assert_eq!(
            fixed.origin_delay_policy(),
            AltSvcOriginDelay::Fixed(Duration::from_millis(250))
        );
        let AltSvcOriginDelay::Rtt(rtt) = measured.origin_delay_policy() else {
            return Err(error::input("expected_alt_svc_rtt_delay"));
        };
        assert_eq!(rtt.capacity().get(), 2);
        assert_eq!(rtt.max_age(), Duration::from_secs(60));
        assert_eq!(rtt.additional_delay(), Duration::from_millis(125));
        for race in [fixed, measured] {
            assert_eq!(race.alternative_setup_limit(), Duration::from_millis(1250));
            assert_eq!(race.max_alternatives().get(), 3);
            assert_eq!(race.broken_backoff().initial(), Duration::from_secs(3));
            assert_eq!(race.broken_backoff().maximum(), Duration::from_secs(720));
        }
        Ok(())
    }
}
