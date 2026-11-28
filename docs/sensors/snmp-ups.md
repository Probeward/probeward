# UPS over SNMP (`snmp_ups`)

Reads an uninterruptible power supply that implements the standard UPS-MIB (RFC 1628): battery status, charge,
runtime, battery voltage and temperature, input and output voltage and frequency, load, and whether it is
running on its battery. The state of the battery is the sensor's own verdict:

| State | Health |
| :--- | :--- |
| battery normal, on mains | Up |
| running on battery (`upsOutputSource` is battery; where the UPS has no such object, `upsSecondsOnBattery` above 0) | Warning |
| battery low | Warning |
| battery depleted | Down |

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `battery_status` | Battery status | none | value map: 1 unknown, 2 normal, 3 low, 4 depleted |
| `on_battery` | On battery | none | value map: 0 no, 1 yes (warning) |
| `charge_pct` | Battery charge | % | warning below 50, error below 20 |
| `runtime_min` | Runtime remaining | min | warning below 10, error below 5 |
| `battery_voltage` | Battery voltage | V | none |
| `battery_temp_c` | Battery temperature | °C | warning above 40, error above 50 |
| `input_voltage` | Input voltage | V | none |
| `input_hz` | Input frequency | Hz | none |
| `output_voltage` | Output voltage | V | none |
| `output_hz` | Output frequency | Hz | none |
| `load_pct` | Load | % | warning above 80, error above 95 |

Objects the UPS does not implement are reported as unknown. Input and output voltage are those of the first
line; load is the highest of the output lines.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `port` | 161 | UDP port of the SNMP agent. |

Suggested interval: 60 seconds. Credential: SNMP. Discovery adds this sensor to a device that answers
`upsBatteryStatus`.

## On the target

The UPS's network management card with SNMP switched on and a read-only community or v3 user. See
[SNMP setup](../setup/snmp.md) for the principle; the card's own configuration screen is where it is done.

## Failures

| Message | Meaning |
| :--- | :--- |
| `the device does not offer the UPS-MIB battery group` (kind `protocol`) | Not a UPS, or the card serves a vendor MIB only. |
| SNMP errors | As for [`snmp_interface`](snmp-interface.md#failures). |

## Verification

**Not verified against a real UPS.** The tests answer the RFC 1628 objects from an agent built from the RFC
(on mains, on battery, low, depleted, missing objects), and a real net-snmp agent is used to check the failure for a
device that is not a UPS. Principle 7 asks for recordings from a real device. Record one with
`fixtures/record-snmp.sh` and add it before relying on this sensor with a particular model; vendors differ in
which optional objects they fill in.
