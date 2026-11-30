//! The `modbus` sensor: read registers, coils or discrete inputs over Modbus TCP and report each as
//! a channel. It only reads.

use super::prometheus::valid_channel_key;
use crate::proto::modbus::{ModbusBlock, ModbusRead, ModbusRequest, ModbusTable};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

const MAX_READS: usize = 50;
const RESERVED: &[&str] = &["connect_ms", "response_ms"];

fn default_port() -> u16 {
    502
}
fn default_unit() -> u8 {
    1
}
fn default_scale() -> f64 {
    1.0
}

/// Which of the four tables of a device to read: `holding` (read-write registers, function 3),
/// `input` (read-only registers, function 4), `coil` (read-write bits, function 1) or `discrete`
/// (read-only bits, function 2). (No comments on the variants, so that the form shows a choice.)
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Table {
    #[default]
    Holding,
    Input,
    Coil,
    Discrete,
}

impl Table {
    fn proto(self) -> ModbusTable {
        match self {
            Table::Holding => ModbusTable::Holding,
            Table::Input => ModbusTable::Input,
            Table::Coil => ModbusTable::Coil,
            Table::Discrete => ModbusTable::DiscreteInput,
        }
    }
}

/// How the registers of one value are read: `u16` and `i16` take one register, `u32`, `i32` and
/// `f32` (IEEE 754 single precision) take two.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DataType {
    #[default]
    U16,
    I16,
    U32,
    I32,
    F32,
}

impl DataType {
    fn registers(self) -> u16 {
        match self {
            DataType::U16 | DataType::I16 => 1,
            _ => 2,
        }
    }
}

/// Which register of a 32-bit value is at the lower address: `big` is the high word (bytes
/// `AB CD`, the usual order), `little` is the low word (bytes `CD AB`, common in controllers
/// and meters).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WordOrder {
    #[default]
    Big,
    Little,
}

/// One value and where it is.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModbusChannel {
    /// Channel key: lower case letters, digits and `_`, at most 40 characters.
    pub key: String,
    /// The table to read.
    #[serde(default)]
    pub table: Table,
    /// The address as it goes on the wire, counted from 0. Documentation that counts from 1
    /// (or writes `40001` for the first holding register) needs one subtracted.
    pub address: u16,
    /// How to read the registers. Not used for coils and discrete inputs, which are 0 or 1.
    #[serde(default)]
    pub data_type: DataType,
    /// The order of the two registers of a 32-bit value. Not used for 16-bit values.
    #[serde(default)]
    pub word_order: WordOrder,
    /// Multiply the value by this, after reading it (`0.1` for a temperature kept in tenths).
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// Add this after scaling.
    #[serde(default)]
    pub offset: f64,
    /// The name shown for the channel. Defaults to the key.
    #[serde(default)]
    pub name: Option<String>,
    /// The unit of the reported value, for example `V`, `A`, `degC`, `%`. Without one the channel
    /// is a plain number.
    #[serde(default)]
    pub unit: Option<String>,
}

/// Parameters of the `modbus` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModbusParams {
    /// TCP port of the device or gateway.
    #[serde(default = "default_port")]
    pub port: u16,
    /// The unit id (slave address). Devices that answer for themselves usually accept 1 or 255;
    /// a gateway uses it to pick the device behind it.
    #[serde(default = "default_unit")]
    pub unit_id: u8,
    /// The values to read (1 to 50). Each is its own request.
    pub reads: Vec<ModbusChannel>,
}

pub struct Modbus;

impl KindSpec for Modbus {
    const KIND: &'static str = "modbus";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = ModbusParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &ModbusParams) -> Vec<ChannelDescriptor> {
        p.reads
            .iter()
            .map(|c| {
                ChannelDescriptor::new(
                    c.key.as_str(),
                    c.name.as_deref().unwrap_or_default(),
                    c.unit.as_deref().unwrap_or_default(),
                )
            })
            .collect()
    }

    fn validate(p: &ModbusParams) -> Result<(), ParamError> {
        if p.port == 0 {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        if p.reads.is_empty() || p.reads.len() > MAX_READS {
            return Err(ParamError::field(
                "reads",
                format!("needs 1 to {MAX_READS} entries"),
            ));
        }
        let mut keys = BTreeSet::new();
        for c in &p.reads {
            let bad = |m: String| ParamError::field("reads", format!("read {:?}: {m}", c.key));
            if !valid_channel_key(&c.key) {
                return Err(bad(
                    "the key must be 1 to 40 characters of a-z, 0-9 and `_`".into(),
                ));
            }
            if RESERVED.contains(&c.key.as_str()) {
                return Err(bad("the key is reserved".into()));
            }
            if !keys.insert(&c.key) {
                return Err(bad("the key is used twice".into()));
            }
            if !c.scale.is_finite() || c.scale == 0.0 {
                return Err(bad("`scale` must be a non-zero number".into()));
            }
            if !c.offset.is_finite() {
                return Err(bad("`offset` must be a number".into()));
            }
            let count = count_of(c);
            if u32::from(c.address) + u32::from(count) > 0x1_0000 {
                return Err(bad(format!(
                    "address {} and {count} registers run past the end of the address space",
                    c.address
                )));
            }
        }
        Ok(())
    }

    fn identity(p: &ModbusParams) -> String {
        let first = p.reads.first();
        format!(
            "modbus:{}:{}:{:?}:{}",
            p.port,
            p.unit_id,
            first.map(|c| c.table).unwrap_or_default(),
            first.map_or(0, |c| c.address)
        )
    }

    fn build(p: ModbusParams) -> Box<dyn Sensor> {
        Box::new(ModbusSensor(p))
    }
}

struct ModbusSensor(ModbusParams);

fn count_of(c: &ModbusChannel) -> u16 {
    if c.table.proto().is_bits() {
        1
    } else {
        c.data_type.registers()
    }
}

/// The number the registers stand for, before scale and offset.
pub(crate) fn decode(words: &[u16], t: DataType, order: WordOrder) -> Option<f64> {
    let one = |w: u16| match t {
        DataType::I16 => f64::from(w as i16),
        _ => f64::from(w),
    };
    match (t, words) {
        (DataType::U16 | DataType::I16, [w]) => Some(one(*w)),
        (_, [a, b]) => {
            let (hi, lo) = match order {
                WordOrder::Big => (*a, *b),
                WordOrder::Little => (*b, *a),
            };
            let raw = (u32::from(hi) << 16) | u32::from(lo);
            Some(match t {
                DataType::U32 => f64::from(raw),
                DataType::I32 => f64::from(raw as i32),
                _ => f64::from(f32::from_bits(raw)),
            })
        }
        _ => None,
    }
}

#[async_trait]
impl Sensor for ModbusSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let reads: Vec<ModbusRead> = p
            .reads
            .iter()
            .map(|c| ModbusRead {
                table: c.table.proto(),
                address: c.address,
                count: count_of(c),
            })
            .collect();
        let req = ModbusRequest {
            addr: ctx.socket(p.port),
            unit: p.unit_id,
            reads,
            timeout: step_timeout(ctx),
        };
        let reply = match ctx.clients.modbus.read(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut channels = vec![
            ChannelValue::new("connect_ms", ms(reply.connect)),
            ChannelValue::new("response_ms", ms(reply.response)),
        ];
        let mut problems = Vec::new();
        for (c, block) in p.reads.iter().zip(&reply.blocks) {
            let value = match block {
                Err(x) => {
                    problems.push(format!("{}: {}", c.key, x.text()));
                    None
                }
                Ok(ModbusBlock::Bits(bits)) => bits.first().map(|b| f64::from(u8::from(*b))),
                Ok(ModbusBlock::Words(w)) => decode(w, c.data_type, c.word_order),
            };
            let value = value
                .map(|v| v * c.scale + c.offset)
                .filter(|v| v.is_finite());
            match value {
                Some(v) => channels.push(ChannelValue::new(c.key.as_str(), v)),
                None => {
                    if block.is_ok() {
                        problems.push(format!("{}: the device sent no usable value", c.key));
                    }
                    channels.push(ChannelValue::unknown(c.key.as_str()));
                }
            }
        }
        if problems.is_empty() {
            PollOutput::ok(
                channels,
                None,
                Some(format!(
                    "{} value(s) read from unit {} in {:.0} ms",
                    p.reads.len(),
                    p.unit_id,
                    ms(reply.response)
                )),
                previous,
            )
        } else {
            PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(problems.join("; ")),
                previous,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_decode_in_either_word_order() {
        // 21.5 as IEEE 754 single precision is 0x41AC0000.
        let f = |w: [u16; 2], o| decode(&w, DataType::F32, o);
        assert_eq!(f([0x41AC, 0], WordOrder::Big), Some(21.5));
        assert_eq!(f([0, 0x41AC], WordOrder::Little), Some(21.5));
        assert_eq!(decode(&[0xFFFF], DataType::I16, WordOrder::Big), Some(-1.0));
        assert_eq!(
            decode(&[0xFFFF], DataType::U16, WordOrder::Big),
            Some(65535.0)
        );
        assert_eq!(
            decode(&[0xFFFF, 0xFFFE], DataType::I32, WordOrder::Big),
            Some(-2.0)
        );
        assert_eq!(
            decode(&[0x0001, 0x0000], DataType::U32, WordOrder::Big),
            Some(65536.0)
        );
        assert_eq!(decode(&[1], DataType::U32, WordOrder::Big), None);
    }
}
