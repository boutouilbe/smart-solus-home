//! SolaX X1-Hybrid Gen2 (SK-SU) spoken to directly in Modbus TCP, on the
//! inverter's own network port: which registers mean what (pure, no I/O).
//!
//! Input registers (function 0x04), addresses and scales from the SolaX
//! plugin of homeassistant-solax-modbus (`plugin_solax.py`, entries allowed
//! for `HYBRID | GEN2 | X1`; Apache-2.0, see `NOTICE`). 32-bit values are
//! low word first (that plugin's `order32 = "little"`).
//!
//! Where the plugin offers more than one register for the same quantity on
//! this generation (the day's and the lifetime production), the block
//! 0x0094 is the one read: to be checked against a Home Assistant reading
//! the same inverter before it is trusted. Read only: nothing here writes.

use std::time::Instant;

use moli_core::{Device, DeviceId, InstanceId, Semantic, Unit, Value};

use crate::deye;
use crate::regs::{Ask, Map, Regs, common_specs, input_specs, put, round, spec, state_spec};

/// What the inverter is doing (register 0x0009).
pub const STATES: [&str; 11] = [
    "waiting",
    "checking",
    "normal",
    "off",
    "permanent_fault",
    "update",
    "eps_check",
    "eps",
    "self_test",
    "idle",
    "standby",
];

/// Lifetime counters: key, low and high registers, divisor.
const TOTALS: [(&str, u16, u16, f64); 4] = [
    ("battery_discharge_energy", 0x001D, 0x001E, 10.0),
    ("battery_charge_energy", 0x0020, 0x0021, 10.0),
    ("energy_export", 0x0048, 0x0049, 100.0),
    ("energy_import", 0x004A, 0x004B, 100.0),
];

/// One SolaX X1-Hybrid Gen2.
#[derive(Debug, Default)]
pub struct Solax {
    counters: deye::Counters,
}

impl Solax {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// A 32-bit value from its low and high words (SolaX's order).
fn low_first(regs: &Regs, low: u16, high: u16) -> Option<f64> {
    regs.wide(high, low)
}

/// A signed 32-bit value from its low and high words.
fn signed_low_first(regs: &Regs, low: u16, high: u16) -> Option<f64> {
    let raw = (u32::from(regs.at(high)?) << 16) | u32::from(regs.at(low)?);
    #[allow(clippy::cast_possible_wrap)]
    Some(f64::from(raw as i32))
}

/// The points beyond what every inverter has.
fn hybrid_specs() -> Vec<moli_core::PointSpec> {
    use moli_i18n::tr;
    let watt = |key: &str, label: &str| spec(key, label, Some(Unit::Watt), Semantic::Other);
    let mut points = vec![
        // Flows around the production, never added to it.
        watt("inverter_power", &tr!("pilotes.solarman.puissance_sortie")),
        watt("grid_power", &tr!("pilotes.solarman.puissance_reseau")),
        watt("load_power", &tr!("pilotes.solarman.consommation")),
        watt("battery_power", &tr!("pilotes.solarman.puissance_batterie")),
        // The house's battery, not a device's cell: no low-battery alert.
        spec(
            "battery",
            &tr!("pilotes.solarman.batterie"),
            Some(Unit::Percent),
            Semantic::Other,
        ),
        spec(
            "battery_voltage",
            &tr!("pilotes.solarman.tension_batterie"),
            Some(Unit::Volt),
            Semantic::Voltage,
        ),
        spec(
            "battery_current",
            &tr!("pilotes.solarman.courant_batterie"),
            Some(Unit::Ampere),
            Semantic::Current,
        ),
        spec(
            "battery_temperature",
            &tr!("pilotes.solarman.temperature_batterie"),
            Some(Unit::Celsius),
            Semantic::Other,
        ),
    ];
    for (key, _, _, _) in TOTALS {
        let label = match key {
            "energy_import" => tr!("pilotes.solarman.energie_soutiree"),
            "energy_export" => tr!("pilotes.solarman.energie_injectee"),
            "battery_charge_energy" => tr!("pilotes.solarman.energie_chargee"),
            _ => tr!("pilotes.solarman.energie_dechargee"),
        };
        points.push(spec(key, &label, Some(Unit::KiloWattHour), Semantic::Other));
    }
    points
}

impl Map for Solax {
    fn name(&self) -> &'static str {
        "solax x1-hybrid gen2"
    }

    fn asks(&self) -> Vec<Ask> {
        vec![Ask::input(0x0000, 0x4C), Ask::input(0x0094, 4)]
    }

    fn device(&self, instance: &InstanceId, id: DeviceId) -> Device {
        use moli_i18n::tr;
        let mut points = common_specs();
        points.push(state_spec(&STATES));
        points.extend(hybrid_specs());
        for n in 1..=2 {
            points.extend(input_specs(n));
        }
        Device {
            id,
            instance: instance.clone(),
            native_name: tr!("pilotes.solarman.onduleur").into(),
            manufacturer: Some("SolaX".into()),
            model: Some("X1-Hybrid Gen2".into()),
            description: None,
            native_room: None,
            members: Vec::new(),
            points,
        }
    }

    #[allow(clippy::too_many_lines)] // one line per point
    fn readings(&mut self, regs: &Regs, _now: Instant) -> Vec<(String, Value)> {
        let mut out = Vec::new();
        let scaled =
            |addr: u16, by: f64, decimals: i32| regs.num(addr).map(|v| round(v / by, decimals));
        let signed = |addr: u16, by: f64, decimals: i32| {
            regs.signed(addr).map(|v| round(v / by, decimals) + 0.0)
        };
        let (pv1, pv2) = (regs.num(0x000A), regs.num(0x000B));
        // What the panels make: the production the counters count.
        put(
            &mut out,
            "power",
            pv1.zip(pv2).map(|(a, b)| a + b),
            (0.0, 15_000.0),
        );
        for (n, voltage, current, power) in [(1, 0x0003, 0x0005, pv1), (2, 0x0004, 0x0006, pv2)] {
            put(
                &mut out,
                &format!("pv{n}_voltage"),
                scaled(voltage, 10.0, 1),
                (0.0, 700.0),
            );
            put(
                &mut out,
                &format!("pv{n}_current"),
                scaled(current, 10.0, 1),
                (0.0, 40.0),
            );
            put(&mut out, &format!("pv{n}_power"), power, (0.0, 15_000.0));
        }
        let inverter = regs.signed(0x0002);
        put(&mut out, "inverter_power", inverter, (-15_000.0, 15_000.0));
        // The meter says what goes out to the grid as positive: turned
        // round, so that drawing from the grid is.
        let measured = signed_low_first(regs, 0x0046, 0x0047);
        put(
            &mut out,
            "grid_power",
            measured.map(|m| -m + 0.0),
            (-30_000.0, 30_000.0),
        );
        // The house: what the inverter gives, plus what the grid gives.
        put(
            &mut out,
            "load_power",
            inverter.zip(measured).map(|(i, m)| i - m + 0.0),
            (-30_000.0, 30_000.0),
        );
        // Charging is positive on the inverter; drawing from the battery is
        // positive here.
        put(
            &mut out,
            "battery_power",
            regs.signed(0x0016).map(|v| -v + 0.0),
            (-15_000.0, 15_000.0),
        );
        put(&mut out, "battery", regs.num(0x001C), (0.0, 100.0));
        put(
            &mut out,
            "battery_voltage",
            signed(0x0014, 10.0, 1),
            (0.0, 1000.0),
        );
        put(
            &mut out,
            "battery_current",
            signed(0x0015, 100.0, 2),
            (-200.0, 200.0),
        );
        put(
            &mut out,
            "battery_temperature",
            regs.signed(0x0018),
            (-40.0, 120.0),
        );
        put(
            &mut out,
            "grid_voltage",
            scaled(0x0000, 10.0, 1),
            (0.0, 300.0),
        );
        put(
            &mut out,
            "grid_current",
            signed(0x0001, 10.0, 1),
            (-100.0, 100.0),
        );
        put(
            &mut out,
            "grid_frequency",
            scaled(0x0007, 100.0, 2),
            (0.0, 70.0),
        );
        put(&mut out, "temperature", regs.signed(0x0008), (-40.0, 120.0));
        put(
            &mut out,
            "energy_today",
            scaled(0x0096, 10.0, 1),
            (0.0, 200.0),
        );
        let lifetime = std::iter::once(("energy", 0x0094, 0x0095, 10.0)).chain(TOTALS);
        for (key, low, high, by) in lifetime {
            if let Some(total) = low_first(regs, low, high)
                .map(|v| round(v / by, 2))
                .filter(|&t| self.counters.accept(key, t))
            {
                out.push((key.to_owned(), Value::Float(total)));
            }
        }
        if let Some(state) = regs.at(0x0009).and_then(|s| STATES.get(usize::from(s))) {
            out.push(("state".into(), Value::Text((*state).into())));
        }
        out
    }

    fn daily(&self) -> Vec<String> {
        vec![
            "energy_today".to_owned(),
            "power".to_owned(),
            "pv1_power".to_owned(),
            "pv2_power".to_owned(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Registers built by hand from the map (never seen on a real inverter):
    /// they prove the map is read as written, not that it is right.
    fn frame() -> Regs {
        let mut main = vec![0u16; 0x4C];
        main[0x00] = 2361; // grid 236.1 V
        main[0x01] = 19; // 1.9 A
        main[0x02] = 387; // inverter 387 W
        main[0x03] = 2818; // PV1 281.8 V
        main[0x04] = 4530; // PV2 453.0 V
        main[0x05] = 1; // 0.1 A
        main[0x06] = 12; // 1.2 A
        main[0x07] = 5000; // 50.00 Hz
        main[0x08] = 36; // 36 °C
        main[0x09] = 2; // normal
        main[0x0A] = 28;
        main[0x0B] = 543;
        main[0x14] = 575; // battery 57.5 V
        main[0x15] = 100; // 1.00 A
        main[0x16] = 55; // charging 55 W
        main[0x18] = 42; // 42 °C
        main[0x1C] = 97; // 97 %
        main[0x1D] = 28_639; // discharged 2863.9 kWh, low word first
        main[0x20] = 32_535; // charged 3253.5 kWh
        main[0x46] = 0xFFD6; // meter −42 W (drawing 42 W), low word
        main[0x47] = 0xFFFF; // high word
        let mut regs = Regs::default();
        regs.push(0x0000, main);
        // Lifetime production 38 323.3 kWh = 383 233 tenths: 0x0005 D901.
        regs.push(0x0094, vec![0xD901, 0x0005, 62, 0]);
        regs
    }

    #[test]
    fn a_frame_built_from_the_map() {
        let mut solax = Solax::new();
        let v: HashMap<_, _> = solax
            .readings(&frame(), Instant::now())
            .into_iter()
            .collect();
        assert_eq!(v["state"], Value::Text("normal".into()));
        for (key, value) in [
            ("power", 571.0),
            ("pv1_voltage", 281.8),
            ("pv1_current", 0.1),
            ("pv2_power", 543.0),
            ("inverter_power", 387.0),
            ("grid_power", 42.0),
            ("load_power", 429.0),
            ("battery_power", -55.0),
            ("battery", 97.0),
            ("battery_voltage", 57.5),
            ("battery_current", 1.0),
            ("battery_temperature", 42.0),
            ("grid_voltage", 236.1),
            ("grid_current", 1.9),
            ("grid_frequency", 50.0),
            ("temperature", 36.0),
            ("energy_today", 6.2),
            ("energy", 38_323.3),
            ("battery_discharge_energy", 2863.9),
            ("battery_charge_energy", 3253.5),
        ] {
            assert_eq!(v.get(key), Some(&Value::Float(value)), "{key}");
        }
        // No meter of its own at all: zero counters are not published.
        assert!(!v.contains_key("energy_import"));
        let instance = InstanceId::from("solax");
        let device = solax.device(&instance, DeviceId::new(&instance, "0"));
        assert!(device.points.iter().all(|p| !p.access.write));
        for key in v.keys() {
            assert!(device.point(key).is_some(), "{key}");
        }
        for semantic in [Semantic::Energy, Semantic::Power] {
            let n = device
                .points
                .iter()
                .filter(|p| p.semantic == semantic)
                .count();
            assert_eq!(n, 1, "{semantic:?}");
        }
    }

    #[test]
    fn every_state_is_named_and_an_unknown_one_is_left_out() {
        let mut solax = Solax::new();
        for (raw, name) in [
            (0, "waiting"),
            (1, "checking"),
            (8, "self_test"),
            (3, "off"),
        ] {
            let mut regs = Regs::default();
            let mut main = vec![0u16; 0x4C];
            main[0x09] = raw;
            regs.push(0x0000, main);
            let v: HashMap<_, _> = solax.readings(&regs, Instant::now()).into_iter().collect();
            assert_eq!(v["state"], Value::Text(name.into()), "{raw}");
        }
        let mut regs = Regs::default();
        let mut main = vec![0u16; 0x4C];
        main[0x09] = 42;
        regs.push(0x0000, main);
        let v: HashMap<_, _> = solax.readings(&regs, Instant::now()).into_iter().collect();
        assert!(!v.contains_key("state"));
    }

    #[test]
    fn a_counter_never_goes_back_and_absurd_values_are_left_out() {
        let mut solax = Solax::new();
        let _ = solax.readings(&frame(), Instant::now());
        let mut main = vec![0u16; 0x4C];
        main[0x1C] = 250; // 250 %
        main[0x1D] = 28_000; // less than before
        let mut regs = Regs::default();
        regs.push(0x0000, main);
        regs.push(0x0094, vec![0xD901, 0x0005, 62, 0]);
        let v: HashMap<_, _> = solax.readings(&regs, Instant::now()).into_iter().collect();
        assert!(!v.contains_key("battery"));
        assert!(!v.contains_key("battery_discharge_energy"));
        assert_eq!(v["energy"], Value::Float(38_323.3));
    }
}
