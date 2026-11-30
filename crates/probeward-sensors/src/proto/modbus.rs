//! Modbus TCP client: the four read functions over one connection. It never writes: no write
//! function code exists in this module, so no sensor setting can make it send one.
//!
//! Frames are the MBAP header (transaction id, protocol id 0, length, unit id) followed by the
//! function code and its data, as in the Modbus Messaging on TCP/IP Implementation Guide.

use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The four tables a device can offer, each read by its own function code.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModbusTable {
    /// Function 1, read-write bits.
    Coil,
    /// Function 2, read-only bits.
    DiscreteInput,
    /// Function 3, read-write 16-bit registers.
    Holding,
    /// Function 4, read-only 16-bit registers.
    Input,
}

impl ModbusTable {
    fn function(self) -> u8 {
        match self {
            ModbusTable::Coil => 1,
            ModbusTable::DiscreteInput => 2,
            ModbusTable::Holding => 3,
            ModbusTable::Input => 4,
        }
    }

    pub fn is_bits(self) -> bool {
        matches!(self, ModbusTable::Coil | ModbusTable::DiscreteInput)
    }

    /// The most items one request may ask for: 2000 bits or 125 registers.
    pub fn max_count(self) -> u16 {
        if self.is_bits() { 2000 } else { 125 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ModbusRead {
    pub table: ModbusTable,
    pub address: u16,
    pub count: u16,
}

#[derive(Clone, Debug)]
pub struct ModbusRequest {
    pub addr: SocketAddr,
    pub unit: u8,
    /// Sent one after the other on one connection, in this order.
    pub reads: Vec<ModbusRead>,
    pub timeout: Duration,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ModbusBlock {
    Words(Vec<u16>),
    Bits(Vec<bool>),
}

/// The device refused one read with an exception code.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ModbusException(pub u8);

impl ModbusException {
    pub fn text(self) -> String {
        let what = match self.0 {
            1 => "illegal function: the device does not support this table",
            2 => "illegal data address: the device has nothing at this address",
            3 => "illegal data value: the count is not accepted",
            4 => "server device failure",
            5 => "acknowledge: the device is busy",
            6 => "server device busy",
            10 => "gateway path unavailable",
            11 => "gateway target device failed to respond: check the unit id",
            _ => "unknown exception",
        };
        format!("exception {}, {what}", self.0)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ModbusReply {
    /// Until the TCP connection was open.
    pub connect: Duration,
    /// From the first request sent until the last answer was read.
    pub response: Duration,
    /// One per read, in the order asked.
    pub blocks: Vec<Result<ModbusBlock, ModbusException>>,
}

#[async_trait]
pub trait ModbusClient: Send + Sync {
    async fn read(&self, req: &ModbusRequest) -> Result<ModbusReply, ProtoError>;
}

pub struct SystemModbus;

/// The request frame for one read.
pub(crate) fn encode_request(tid: u16, unit: u8, read: &ModbusRead) -> [u8; 12] {
    let mut f = [0u8; 12];
    f[0..2].copy_from_slice(&tid.to_be_bytes());
    // Protocol id 0, then the length of what follows: unit id, function and four bytes of data.
    f[4..6].copy_from_slice(&6u16.to_be_bytes());
    f[6] = unit;
    f[7] = read.table.function();
    f[8..10].copy_from_slice(&read.address.to_be_bytes());
    f[10..12].copy_from_slice(&read.count.to_be_bytes());
    f
}

/// Read what a device answered to `read`, from the bytes after the MBAP header's length field:
/// unit id, function code and data.
pub(crate) fn decode_answer(
    unit: u8,
    read: &ModbusRead,
    body: &[u8],
) -> Result<Result<ModbusBlock, ModbusException>, ProtoError> {
    let [got_unit, function, rest @ ..] = body else {
        return Err(ProtoError::protocol("the answer is too short to be Modbus"));
    };
    if *got_unit != unit {
        return Err(ProtoError::protocol(format!(
            "the answer is for unit {got_unit}, not {unit}"
        )));
    }
    let want = read.table.function();
    if *function == want | 0x80 {
        return match rest {
            [code] => Ok(Err(ModbusException(*code))),
            _ => Err(ProtoError::protocol("malformed Modbus exception answer")),
        };
    }
    if *function != want {
        return Err(ProtoError::protocol(format!(
            "the answer is for function {function}, not {want}"
        )));
    }
    let [byte_count, data @ ..] = rest else {
        return Err(ProtoError::protocol("the answer has no byte count"));
    };
    if usize::from(*byte_count) != data.len() {
        return Err(ProtoError::protocol(format!(
            "the byte count {byte_count} does not match the {} bytes that follow",
            data.len()
        )));
    }
    let count = usize::from(read.count);
    if read.table.is_bits() {
        if data.len() != count.div_ceil(8) {
            return Err(ProtoError::protocol(format!(
                "asked for {count} bits and got {} bytes",
                data.len()
            )));
        }
        let bits = (0..count)
            .map(|i| data[i / 8] >> (i % 8) & 1 == 1)
            .collect();
        Ok(Ok(ModbusBlock::Bits(bits)))
    } else {
        if data.len() != count * 2 {
            return Err(ProtoError::protocol(format!(
                "asked for {count} registers and got {} bytes",
                data.len()
            )));
        }
        let words = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|w| u16::from_be_bytes(*w))
            .collect();
        Ok(Ok(ModbusBlock::Words(words)))
    }
}

async fn exchange(
    stream: &mut tokio::net::TcpStream,
    tid: u16,
    unit: u8,
    read: &ModbusRead,
) -> Result<Result<ModbusBlock, ModbusException>, ProtoError> {
    let send = |e: std::io::Error| io_error("send to the Modbus device", &e);
    stream
        .write_all(&encode_request(tid, unit, read))
        .await
        .map_err(send)?;
    let mut head = [0u8; 7];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => {
                ProtoError::protocol("the device closed the connection without answering")
            }
            _ => io_error("read from the Modbus device", &e),
        })?;
    let got_tid = u16::from_be_bytes([head[0], head[1]]);
    let protocol = u16::from_be_bytes([head[2], head[3]]);
    let length = usize::from(u16::from_be_bytes([head[4], head[5]]));
    if protocol != 0 {
        return Err(ProtoError::protocol(
            "the answer is not Modbus (protocol id is not 0); is this the right port?",
        ));
    }
    if got_tid != tid {
        return Err(ProtoError::protocol(format!(
            "the answer carries transaction {got_tid}, not {tid}"
        )));
    }
    // The length counts the unit id, which is already in `head`. A Modbus PDU is at most 253
    // bytes, so anything longer is not a Modbus answer.
    if !(2..=254).contains(&length) {
        return Err(ProtoError::protocol(format!(
            "the answer claims a length of {length}, which Modbus does not allow"
        )));
    }
    let mut body = vec![0u8; length - 1];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| io_error("read from the Modbus device", &e))?;
    let mut with_unit = Vec::with_capacity(length);
    with_unit.push(head[6]);
    with_unit.extend_from_slice(&body);
    decode_answer(unit, read, &with_unit)
}

#[async_trait]
impl ModbusClient for SystemModbus {
    async fn read(&self, req: &ModbusRequest) -> Result<ModbusReply, ProtoError> {
        let started = Instant::now();
        let run = async {
            let mut stream = tokio::net::TcpStream::connect(req.addr)
                .await
                .map_err(|e| io_error(&format!("connect to {}", req.addr), &e))?;
            let _ = stream.set_nodelay(true);
            let connect = started.elapsed();
            let asked = Instant::now();
            let mut blocks = Vec::with_capacity(req.reads.len());
            for (i, read) in req.reads.iter().enumerate() {
                // The transaction id only has to differ between requests on this connection.
                let tid = (i % usize::from(u16::MAX)) as u16 + 1;
                blocks.push(exchange(&mut stream, tid, req.unit, read).await?);
            }
            Ok(ModbusReply {
                connect,
                response: asked.elapsed(),
                blocks,
            })
        };
        match tokio::time::timeout(req.timeout, run).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "{} did not answer within {} ms",
                req.addr,
                req.timeout.as_millis()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(table: ModbusTable, count: u16) -> ModbusRead {
        ModbusRead {
            table,
            address: 0,
            count,
        }
    }

    #[test]
    fn request_frame_layout() {
        let f = encode_request(
            0x0102,
            7,
            &ModbusRead {
                table: ModbusTable::Input,
                address: 0x0010,
                count: 2,
            },
        );
        assert_eq!(f, [1, 2, 0, 0, 0, 6, 7, 4, 0, 0x10, 0, 2]);
    }

    #[test]
    fn registers_and_bits_decode() {
        let r = decode_answer(1, &read(ModbusTable::Holding, 2), &[1, 3, 4, 0, 100, 1, 0]).unwrap();
        assert_eq!(r, Ok(ModbusBlock::Words(vec![100, 256])));
        // Bit 0 is the first coil, in the low bit of the first byte.
        let r = decode_answer(
            1,
            &read(ModbusTable::Coil, 10),
            &[1, 1, 2, 0b0000_0101, 0b10],
        );
        assert_eq!(
            r.unwrap(),
            Ok(ModbusBlock::Bits(
                [
                    true, false, true, false, false, false, false, false, false, true
                ]
                .to_vec()
            ))
        );
    }

    #[test]
    fn exceptions_and_mismatches() {
        let r = decode_answer(1, &read(ModbusTable::Holding, 1), &[1, 0x83, 2]).unwrap();
        assert_eq!(r, Err(ModbusException(2)));
        assert!(ModbusException(2).text().contains("address"));
        for bad in [
            &[2u8, 3, 2, 0, 1][..],     // other unit
            &[1, 4, 2, 0, 1][..],       // other function
            &[1, 3, 4, 0, 1][..],       // byte count does not match the data
            &[1, 3, 4, 0, 1, 0, 2][..], // two registers for one
            &[1][..],                   // too short
        ] {
            assert!(
                decode_answer(1, &read(ModbusTable::Holding, 1), bad).is_err(),
                "{bad:?}"
            );
        }
    }
}
