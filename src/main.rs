#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::collections::HashMap;
use crate::DnsError::MessageParseError;
use std::fmt::{Display, Formatter};
use std::net::UdpSocket;
use clap::Parser;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum DnsError {
    #[error("Failed to parse message: {0}")]
    MessageParseError(#[from] Box<DnsError>),

    #[error("Invalid DNS opcode: {0}")]
    InvalidOpCode(u8),

    #[error("Invalid DNS RCODE: {0}")]
    InvalidRCode(u8),

    #[error("Invalid DNS QR indicator: {0}")]
    InvalidQRIndicator(u8),

    #[error("Buffer too short to generate message")]
    BufferTooShort,

    #[error("Invalid DNS header length: {0}. Must be 12 bytes")]
    InvalidHeaderLength(usize),

    #[error("Label invalid format: {0}")]
    LabelFormatError(String),

    #[error("Truncated labels: missing null terminator")]
    LabelMissingNullTerminator,

    #[error("Recursive resolution failed: {0}")]
    RecursiveResolutionFailure(#[from] ResolverError),

    #[error("Invalid DNS class: {0}")]
    InvalidClass(u16),
}

/// Query/Response Indicator
#[derive(Debug, PartialEq, Clone)]
enum













































































































































































































QR {
    /// Indicates that this message is a query. Value is 0.
    Query,
    /// Indicates that this message is a response. Value is 1.
    Response
}

impl QR {
    fn value(&self) -> u8 {
        match *self {
            QR::Query => 0,
            QR::Response => 1
        }
    }

    /// This function expects a single byte with the relevant QR bit shifted to the far right.
    fn from_byte(byte: u8) -> Result<QR, DnsError> {
        match byte & 0b0000_0001 {
            0 => Ok(QR::Query),
            1 => Ok(QR::Response),
            // This should be impossible
            _ => Err(DnsError::InvalidQRIndicator(byte))
        }
    }
}

impl Display for QR {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            QR::Query => write!(f, "QUERY"),
            QR::Response => write!(f, "RESPONSE")
        }
    }
}

/// https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1
#[derive(Debug, PartialEq, Clone)]
enum OpCode {
    Query,
    IQuery,
    Status,
    Reserved(u8),
}

impl OpCode {
    fn value(&self) -> u8 {
        match *self {
            OpCode::Query => 0,
            OpCode::IQuery => 1,
            OpCode::Status => 2,
            OpCode::Reserved(byte) => byte,
        }
    }

    /// OpCodes are 4-bit max (0-15). DnsError::InvalidOpCode will be thrown if >=16 is passed in.
    fn from_byte(byte: u8) -> Result<OpCode, DnsError> {
        if byte > 15 {
            return Err(DnsError::InvalidOpCode(byte))
        }
        match byte {
            0 => Ok(OpCode::Query),
            1 => Ok(OpCode::IQuery),
            2 => Ok(OpCode::Status),
            _ => Ok(OpCode::Reserved(byte)),
        }
    }
}

impl Display for OpCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum RCode {
    NoError,
    FormatError,
    ServerFailure,
    NameError,
    NotImplemented,
    Refused,
    Reserved(u8),
}

impl RCode {
    fn value(&self) -> u8 {
        match *self {
            RCode::NoError => 0,
            RCode::FormatError => 1,
            RCode::ServerFailure => 2,
            RCode::NameError => 3,
            RCode::NotImplemented => 4,
            RCode::Refused => 5,
            RCode::Reserved(byte) => byte,
        }
    }

    fn from_byte(byte: u8) -> Result<RCode, DnsError>{
        // Max 4 bits
        if byte > 15 {
            return Err(DnsError::InvalidRCode(byte))
        }
        match byte {
            0 => Ok(RCode::NoError),
            1 => Ok(RCode::FormatError),
            2 => Ok(RCode::ServerFailure),
            3 => Ok(RCode::NameError),
            4 => Ok(RCode::NotImplemented),
            5 => Ok(RCode::Refused),
            _ => Ok(RCode::Reserved(byte)),
        }
    }
}

impl Display for RCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

/// The different message components should implement this trait and be able to write themselves into a buffer.
/// By having access to the buffer, the implementation can perform DNS compression.
/// Implementers should look back over the buffer to identify labels that can be pointed to.
/// More details can be found here: https://www.rfc-editor.org/rfc/rfc1035#section-4.1.4
trait WriteInto<T> {
    fn write_into(&self, buffer: &mut T, pointers: &mut HashMap<String, u16>) -> Result<(), DnsError>;
}

/// Represents a DNS message as per RFC 1035.
#[derive(Debug, Clone)]
struct DnsMessage {
    header: DnsHeader,
    questions: Vec<DnsQuestion>,
    answers: Vec<DnsResourceRecord>,
    authorities: Vec<DnsResourceRecord>,
    additional: Vec<DnsResourceRecord>
}

impl DnsMessage {

    fn add_answer(&mut self, answer: DnsResourceRecord) {
        self.header.answer_record_count += 1;
        self.answers.push(answer);
    }

    fn add_authority(&mut self, authority: DnsResourceRecord) {
        self.header.authority_record_count += 1;
        self.authorities.push(authority);
    }

    fn add_additional(&mut self, additional: DnsResourceRecord) {
        self.header.additional_record_count += 1;
        self.additional.push(additional);
    }

    fn new_query(questions: Vec<DnsQuestion>) -> DnsMessage {
        let header = DnsHeader {
            packet_id: 12345,
            qr_indicator: QR::Query,
            opcode: OpCode::Query,
            authoritative_answer: false,
            truncation: false,
            recursion_desired: true,
            recursion_available: false,
            reserved: 0,
            response_code: RCode::NoError,
            question_count: questions.len() as u16,
            answer_record_count: 0,
            authority_record_count: 0,
            additional_record_count: 0,
        };

        DnsMessage {
            header,
            questions,
            answers: Vec::new(),
            authorities: Vec::new(),
            additional: Vec::new()
        }
    }

    fn from_bytes(bytes: &[u8]) -> Result<(DnsMessage, usize), DnsError> {
        let mut bytes_index = 0;

        if bytes.len() < 12 {
            return Err(DnsError::BufferTooShort)
        }
        let header = DnsHeader::from_bytes(&bytes[bytes_index..12])?;
        bytes_index += 12;

        // Handle questions
        let mut questions = Vec::new();
        for _ in 0..header.question_count as usize {
            let (question, bytes_processed) = match DnsQuestion::from_bytes(bytes, bytes_index) {
              Ok((question, bytes_processed)) => (question, bytes_processed),
              Err(e) => return Err(MessageParseError(Box::new(e)))
            };
            questions.push(question);
            bytes_index += bytes_processed;
        }

        // Handle answers
        let mut answers = Vec::new();
        for _ in 0..header.answer_record_count as usize {
            let (answer, bytes_processed) = match DnsResourceRecord::from_bytes(bytes, bytes_index) {
                Ok((answer, bytes_processed)) => (answer, bytes_processed),
                Err(e) => return Err(MessageParseError(Box::new(e)))
            };
            answers.push(answer);
            bytes_index += bytes_processed;
        }

        let mut authorities = Vec::new();
        for _ in 0..header.authority_record_count as usize {
            let (authority, bytes_processed) = match DnsResourceRecord::from_bytes(bytes, bytes_index) {
                Ok((authority, bytes_processed)) => (authority, bytes_processed),
                Err(e) => return Err(MessageParseError(Box::new(e)))
            };
            authorities.push(authority);
            bytes_index += bytes_processed;
        }

        let mut additional = Vec::new();
        for _ in 0..header.additional_record_count as usize {
            let (authority, bytes_processed) = match DnsResourceRecord::from_bytes(bytes, bytes_index) {
                Ok((authority, bytes_processed)) => (authority, bytes_processed),
                Err(e) => return Err(MessageParseError(Box::new(e)))
            };
            additional.push(authority);
            bytes_index += bytes_processed;
        }

        Ok((DnsMessage { header, questions, answers, authorities, additional }, bytes_index))
    }

    fn to_bytes(self) -> Result<Vec<u8>, DnsError> {
        let mut bytes = vec!();
        let mut pointers: HashMap<String, u16> = HashMap::new();

        self.write_into(&mut bytes, &mut pointers)?;

        Ok(bytes)
    }
}

impl WriteInto<Vec<u8>> for DnsMessage {
    fn write_into(&self, buffer: &mut Vec<u8>, pointers: &mut HashMap<String, u16>) -> Result<(), DnsError> {
        buffer.extend_from_slice(self.header.clone().to_bytes().as_slice());
        for q in &self.questions {
            q.write_into(buffer, pointers)?;
        }
        for a in &self.answers {
            a.write_into(buffer, pointers)?;
        }
        for a in &self.authorities {
            a.write_into(buffer, pointers)?;
        }
        for a in &self.additional {
            a.write_into(buffer, pointers)?;
        }
        Ok(())
    }
}

impl Display for DnsMessage {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "Message[Header: {}|Questions: {}|Answers: {}|Authorities: {}|Additional: {}]", self.header, self.questions.len(), self.answers.len(), self.authorities.len(), self.additional.len())?;
        for q in &self.questions {
            writeln!(f, "Question: {}", q)?;
        }
        for a in &self.answers {
            writeln!(f, "Answer: {}", a)?;
        }
        for a in &self.authorities {
            writeln!(f, "Authority: {}", a)?;
        }
        for a in &self.additional {
            writeln!(f, "Additional: {}", a)?;
        }
        Ok(())
    }
}

/// RFC 1035 DNS Header
///
/// The DNS header is 12-bytes with information on the structure of the remaining message.
///
/// https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1
#[derive(Debug, Clone)]
struct DnsHeader {
    packet_id: u16, // ID
    qr_indicator: QR, // QR
    opcode: OpCode, // OPCODE
    authoritative_answer: bool, // AA
    truncation: bool, // TC
    recursion_desired: bool, // RD
    recursion_available: bool, // RA
    reserved: u8, // Z - 3 bits in RFC1035, but this shows the nuance with other specs: https://unix.stackexchange.com/a/591345
    response_code: RCode, // RCODE
    question_count: u16, // QDCOUNT
    answer_record_count: u16, // ANCOUNT
    authority_record_count: u16, // NSCOUNT
    additional_record_count: u16, // ARCOUNT
}

impl DnsHeader {
    /// https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1
    ///
    /// There are 5 16-bit fields in the header.
    ///
    /// The 3rd and 4th byte contain various lengths of flags. The format is:
    /// ```
    /// 1 1111 1 1 1    1 111 1111
    /// │ │    │ │ │    │ │   └ RCODE
    /// │ │    │ │ │    │ └ Z
    /// │ │    │ │ │    └ RA
    /// │ │    │ │ └ RD
    /// │ │    │ └ TC
    /// │ │    └ AA
    /// │ └ OPCODE
    /// └ QR
    /// ```
    /// - Packet ID (ID) = 16 bits
    /// - Query/response indicator (QR) = 1 bit
    /// - Operaction code (OPCODE) = 4 bits
    /// - Authoritative answer (AA) = 1 bit
    /// - Truncation (TC) = 1 bit
    /// - Recursion desired (RD) = 1 bit
    /// - Recursion available (RA) = 1 bit
    /// - Reserved (Z) = 3 bits
    /// - Response code (RCODE) = 4 bits
    /// - Question count (QDCOUNT) = 16 bits
    /// - Answer record count (ANCOUNT) = 16 bits
    /// - Authority record count (NSCOUNT) = 16 bits
    /// - Additional record count (ARCOUNT) = 16 bits
    fn from_bytes(bytes: &[u8]) -> Result<DnsHeader, DnsError> {
        if bytes.len() != 12 {
            return Err(DnsError::InvalidHeaderLength(bytes.len()));
        }

        let packet_id = u16::from_be_bytes([bytes[0], bytes[1]]);
        // Flags
        let qr_indicator = QR::from_byte(bytes[2] >> 7)?;
        let opcode = OpCode::from_byte((bytes[2] & 0b0111_1000) >> 3)?;
        let authoritative_answer = (bytes[2] & 0b0000_0100) == 0b0000_0100;
        let truncation = (bytes[2] & 0b0000_0010) == 0b0000_0010;
        let recursion_desired = (bytes[2] & 0b0000_0001) == 0b0000_0001;
        let recursion_available = (bytes[3] & 0b1000_0000) == 0b1000_0000;
        let reserved = (bytes[3] & 0b0111_0000) >> 4;
        let response_code = RCode::from_byte(bytes[3] & 0b0000_1111)?;
        // counts
        let question_count = u16::from_be_bytes([bytes[4], bytes[5]]);
        let answer_record_count = u16::from_be_bytes([bytes[6], bytes[7]]);
        let authority_record_count = u16::from_be_bytes([bytes[8], bytes[9]]);
        let additional_record_count = u16::from_be_bytes([bytes[10], bytes[11]]);

        Ok(DnsHeader {
            packet_id,
            qr_indicator,
            opcode,
            authoritative_answer,
            truncation,
            recursion_desired,
            recursion_available,
            reserved,
            response_code,
            question_count,
            answer_record_count,
            authority_record_count,
            additional_record_count,
        })
    }

    fn to_bytes(self) -> Vec<u8> {
        let mut result = [0; 12];

        result[0..2].copy_from_slice(&self.packet_id.to_be_bytes());

        // Within a single byte we have q/r indicator (1bit), opcode (4bits), authoritative answer (1bit), truncation (1bit), recursion desired (1bit)
        // ABBBBCDE
        // A = Query/Response Indicator
        // B = Opcode
        // C = Authoritative Answer
        // D = Truncation
        // E = Recursion Desired
        result[2] = self.qr_indicator.value() << 7;
        result[2] |= self.opcode.value() << 3;
        result[2] |= if self.authoritative_answer { 0b0000_0100 } else { 0 };
        result[2] |= if self.truncation { 0b0000_0010 } else { 0 };
        result[2] |= if self.recursion_desired { 0b0000_0001 } else { 0 };

        result[3] = if self.recursion_available { 0b1000_0000 } else { 0 };
        result[3] |= self.reserved << 4;
        result[3] |= self.response_code.value();

        result[4..6].copy_from_slice(&self.question_count.to_be_bytes());
        result[6..8].copy_from_slice(&self.answer_record_count.to_be_bytes());
        result[8..10].copy_from_slice(&self.authority_record_count.to_be_bytes());
        result[10..12].copy_from_slice(&self.additional_record_count.to_be_bytes());

        result.as_slice().to_vec()
    }
}

impl WriteInto<Vec<u8>> for DnsHeader {
    fn write_into(&self, buffer: &mut Vec<u8>, _: &mut HashMap<String, u16>) -> Result<(), DnsError> {
        buffer[0..2].copy_from_slice(&self.packet_id.to_be_bytes());

        // Within a single byte we have q/r indicator (1bit), opcode (4bits), authoritative answer (1bit), truncation (1bit), recursion desired (1bit)
        // ABBBBCDE
        // A = Query/Response Indicator
        // B = Opcode
        // C = Authoritative Answer
        // D = Truncation
        // E = Recursion Desired
        buffer[2] = self.qr_indicator.value() << 7;
        buffer[2] |= self.opcode.value() << 3;
        buffer[2] |= if self.authoritative_answer { 0b0000_0100 } else { 0 };
        buffer[2] |= if self.truncation { 0b0000_0010 } else { 0 };
        buffer[2] |= if self.recursion_desired { 0b0000_0001 } else { 0 };

        buffer[3] = if self.recursion_available { 0b1000_0000 } else { 0 };
        buffer[3] |= self.reserved << 4;
        buffer[3] |= self.response_code.value();

        buffer[4..6].copy_from_slice(&self.question_count.to_be_bytes());
        buffer[6..8].copy_from_slice(&self.answer_record_count.to_be_bytes());
        buffer[8..10].copy_from_slice(&self.authority_record_count.to_be_bytes());
        buffer[10..12].copy_from_slice(&self.additional_record_count.to_be_bytes());
        Ok(())
    }
}

impl Display for DnsHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Header[ID: {}|QR: {}|OPCODE: {}|AA: {}|TC: {}|RD: {}|RA: {}|Z: {}|RCODE: {}|QDCOUNT: {}|ANCOUNT: {}|NSCOUNT: {}|ARCOUNT: {}]",
               self.packet_id, self.qr_indicator, self.opcode, self.authoritative_answer, self.truncation, self.recursion_desired, self.recursion_available, self.reserved, self.response_code, self.question_count, self.answer_record_count, self.authority_record_count, self.additional_record_count)
    }
}

#[derive(Debug, Clone)]
struct DnsQuestion {
    name: Vec<String>,
    record_type: DnsType,
    record_class: DnsClass,
}

impl DnsQuestion {
    fn new(name: Vec<String>, record_type: DnsType, record_class: DnsClass) -> Result<DnsQuestion, DnsError> {
        Ok(DnsQuestion { name, record_type, record_class })
    }

    /// Parses a DNS question from a byte slice
    ///
    /// Returns the parsed question and the number of bytes processed
    fn from_bytes(bytes: &[u8], start: usize) -> Result<(DnsQuestion, usize), DnsError> {
        if bytes.is_empty() {
            return Err(DnsError::BufferTooShort);
        }

        let mut index = start;
        let (labels, bytes_processed) = get_labels(bytes, index)?;
        index += bytes_processed;

        let record_type = DnsType::from_u16(u16::from_be_bytes([bytes[index], bytes[index + 1]]))?;
        index += 2;
        let record_class = DnsClass::from_u16(u16::from_be_bytes([bytes[index], bytes[index + 1]]))?;
        index += 2;
        Ok((DnsQuestion { name: labels, record_type, record_class }, index-start))
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![];
        for label in &self.name {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes.extend_from_slice(&self.record_type.to_u16().to_be_bytes());
        bytes.extend_from_slice(&self.record_class.to_u16().to_be_bytes());
        bytes
    }
}

impl WriteInto<Vec<u8>> for DnsQuestion {
    fn write_into(&self, buffer: &mut Vec<u8>, pointers: &mut HashMap<String, u16>) -> Result<(), DnsError> {
        let mut name = self.name.clone();
        while !name.is_empty() {
            if let Some(pointer) = pointers.get(&labels_to_string(&name)) {
                let dns_pointer: u16 = pointer | 0b1100_0000_0000_0000;
                buffer.extend_from_slice(&dns_pointer.to_be_bytes());
                break;
            } else {
                // Store the pointer to the name in the map
                pointers.insert(labels_to_string(&name), buffer.len() as u16);

                let label = name.remove(0);
                buffer.push(label.len() as u8);
                buffer.extend_from_slice(label.as_bytes());
                if name.is_empty() {
                    buffer.push(0);
                }
            }
        }
        buffer.extend_from_slice(&self.record_type.to_u16().to_be_bytes());
        buffer.extend_from_slice(&self.record_class.to_u16().to_be_bytes());
        Ok(())
    }
}

impl Display for DnsQuestion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Question[{}|{}|{}]", self.name.join("."), self.record_type, self.record_class)
    }
}

#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::upper_case_acronyms)]
enum DnsType {
    A,
    NS,
    MD, // Obsolete
    MF, // Obsolete
    CNAME,
    SOA,
    MB, // Experimental?
    MG,
    MR,
    NULL,
    WKS,
    PTR,
    HINFO,
    MINFO,
    MX,
    TXT,
    AAAA,
    SRV,

    // MISC - Generic type to hold u16 data if they do not fall into any other catagory
    MISC(u16),

    // QTYPES - Valid as part of a query
    AXFR,
    MAILB,
    MAILA,
    ANY,
}

impl DnsType {
    fn from_u16(value: u16) -> Result<DnsType, DnsError> {
        match value {
            1 => Ok(DnsType::A),
            2 => Ok(DnsType::NS),
            3 => Ok(DnsType::MD),
            4 => Ok(DnsType::MF),
            5 => Ok(DnsType::CNAME),
            6 => Ok(DnsType::SOA),
            7 => Ok(DnsType::MB),
            8 => Ok(DnsType::MG),
            9 => Ok(DnsType::MR),
            10 => Ok(DnsType::NULL),
            11 => Ok(DnsType::WKS),
            12 => Ok(DnsType::PTR),
            13 => Ok(DnsType::HINFO),
            14 => Ok(DnsType::MINFO),
            15 => Ok(DnsType::MX),
            16 => Ok(DnsType::TXT),
            28 => Ok(DnsType::AAAA),
            33 => Ok(DnsType::SRV),
            // QTYPEs
            252 => Ok(DnsType::AXFR),
            253 => Ok(DnsType::MAILB),
            254 => Ok(DnsType::MAILA),
            255 => Ok(DnsType::ANY),
            // If none match, lets hold it in the "MISC" type with the value
            _ => Ok(DnsType::MISC(value)),
        }
    }

    fn to_u16(&self) -> u16 {
        match self {
            DnsType::A => 1,
            DnsType::NS => 2,
            DnsType::MD => 3,
            DnsType::MF => 4,
            DnsType::CNAME => 5,
            DnsType::SOA => 6,
            DnsType::MB => 7,
            DnsType::MG => 8,
            DnsType::MR => 9,
            DnsType::NULL => 10,
            DnsType::WKS => 11,
            DnsType::PTR => 12,
            DnsType::HINFO => 13,
            DnsType::MINFO => 14,
            DnsType::MX => 15,
            DnsType::TXT => 16,
            DnsType::AAAA => 28,
            DnsType::SRV => 33,
            // QTYPEs
            DnsType::AXFR => 252,
            DnsType::MAILB => 253,
            DnsType::MAILA => 254,
            DnsType::ANY => 255,
            // Unknown type, return the value as is
            DnsType::MISC(value) => *value,
        }
    }

    fn is_qtype(&self) -> bool {
        matches!(self, DnsType::AXFR | DnsType::MAILB | DnsType::MAILA | DnsType::ANY)
    }
}

impl Display for DnsType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Debug, Clone)]
#[derive(PartialEq)]
enum DnsClass {
    IN,
    CS,
    CH,
    HS,
    // QCLASSes
    ANY,
    /// MISC used as a holder for unmatched u16 values. EDNS options are stored in this type.
    MISC(u16)
}

impl DnsClass {
    fn from_u16(value: u16) -> Result<DnsClass, DnsError> {
        match value {
            1 => Ok(DnsClass::IN),
            2 => Ok(DnsClass::CS),
            3 => Ok(DnsClass::CH),
            4 => Ok(DnsClass::HS),
            255 => Ok(DnsClass::ANY),
            _ => Ok(DnsClass::MISC(value)),
        }
    }

    fn to_u16(&self) -> u16 {
        match self {
            DnsClass::IN => 1,
            DnsClass::CS => 2,
            DnsClass::CH => 3,
            DnsClass::HS => 4,
            DnsClass::ANY => 255,
            DnsClass::MISC(value) => *value,
        }
    }
}

impl Display for DnsClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

/// Represents a DNS answer record as per RFC 1035
#[derive(Debug, Clone)]
struct DnsResourceRecord {
    name: Vec<String>,
    record_type: DnsType,
    class: DnsClass,
    ttl: u32,
    data_length: u16,
    data: Vec<u8>
}

impl DnsResourceRecord {
    fn new(name: Vec<String>, record_type: DnsType, class: DnsClass, ttl: u32, data_length: u16, data: Vec<u8>) -> Result<DnsResourceRecord, DnsError> {
        Ok(DnsResourceRecord { name, record_type, class, ttl, data_length, data })
    }

    // fn to_bytes(self) -> Vec<u8> {
    //     let mut bytes = vec![];
    //     for label in self.name {
    //         bytes.push(label.len() as u8);
    //         bytes.extend_from_slice(label.as_bytes());
    //     }
    //     bytes.push(0);
    //     bytes.extend_from_slice(&self.record_type.to_be_bytes());
    //     bytes.extend_from_slice(&self.class.to_be_bytes());
    //     bytes.extend_from_slice(&self.ttl.to_be_bytes());
    //     bytes.extend_from_slice(&self.data_length.to_be_bytes());
    //     bytes.extend_from_slice(&self.data);
    //     bytes
    // }

    /// Parses a DNS resource record from a byte slice
    /// Due to message compression, the entire message bytes must be available to this function.
    ///
    /// Returns the parsed resource record and the number of bytes processed
    fn from_bytes(bytes: &[u8], start: usize) -> Result<(DnsResourceRecord, usize), DnsError> {
        let mut index = start;
        let (labels, bytes_processed) = get_labels(&bytes, index)?;
        index += bytes_processed;

        let record_type = DnsType::from_u16(u16::from_be_bytes([bytes[index], bytes[index + 1]]))?;
        index += 2;
        let record_class = DnsClass::from_u16(u16::from_be_bytes([bytes[index], bytes[index + 1]]))?;
        index += 2;
        let ttl = u32::from_be_bytes([bytes[index], bytes[index + 1], bytes[index + 2], bytes[index + 3]]);
        index += 4;
        let data_length = u16::from_be_bytes([bytes[index], bytes[index + 1]]);
        index += 2;
        let data = bytes[index..index + data_length as usize].to_vec();
        index += data_length as usize;
        Ok((DnsResourceRecord { name: labels, record_type, class: record_class, ttl, data_length, data }, index-start))
    }
}

impl WriteInto<Vec<u8>> for DnsResourceRecord {
    fn write_into(&self, buffer: &mut Vec<u8>, pointers: &mut HashMap<String, u16>) -> Result<(), DnsError> {
        if self.name.is_empty() {
            // This counts as "root". dig requests have an additional RR added that uses root
            buffer.push(0);
        } else {
            let mut name = self.name.clone();
            while !name.is_empty() {
                if let Some(pointer) = pointers.get(&labels_to_string(&name)) {
                    let dns_pointer: u16 = pointer | 0b1100_0000_0000_0000;
                    println!("{:#018b}", dns_pointer);
                    buffer.extend_from_slice(&(dns_pointer.to_be_bytes()));
                    break;
                } else {
                    // Store the pointer to the name in the map
                    pointers.insert(labels_to_string(&name), buffer.len() as u16);

                    let label = name.remove(0);
                    buffer.push(label.len() as u8);
                    buffer.extend_from_slice(label.as_bytes());
                    if name.is_empty() {
                        buffer.push(0);
                    }
                }
            }
        }
        buffer.extend_from_slice(&self.record_type.to_u16().to_be_bytes());
        buffer.extend_from_slice(&self.class.to_u16().to_be_bytes());
        buffer.extend_from_slice(&self.ttl.to_be_bytes());
        buffer.extend_from_slice(&self.data_length.to_be_bytes());
        buffer.extend_from_slice(&self.data);
        Ok(())
    }
}

impl Display for DnsResourceRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RR[NAME: {}|TYPE: {}|CLASS: {}|TTL: {}|RDLENGTH: {}|RDATA: {:x?}]", self.name.join("."), self.record_type, self.class, self.ttl, self.data_length, self.data)
    }
}

fn create_response(message: DnsMessage, resolver: &DnsResolver) -> Result<DnsMessage, DnsError> {
    let mut response = message.clone();
    response.header.qr_indicator = QR::Response;
    response.header.recursion_available = true;

    if message.header.opcode == OpCode::Query {
        response.header.response_code = RCode::NoError;
    } else {
        response.header.response_code = RCode::NotImplemented;
    }

    for question in &message.questions {
        let single_message = DnsMessage::new_query(vec![question.clone()]);
        match resolver.resolve(single_message) {
            Ok(resolver_response) => {
                for answer in &resolver_response.answers {
                    response.add_answer(answer.clone());
                }
            },
            Err(e) => {
                eprintln!("Failed to resolve question {}: {}", question, e);
            }
        }
    }

    Ok(response)
}

fn labels_to_string(labels: &Vec<String>) -> String {
    labels.join(".")
}

#[derive(Error, Debug)]
pub enum ResolverError {
    #[error("Failed to bind to socket: {0}")]
    SocketBindError(Box<dyn std::error::Error>),

    #[error("Failed to send UDP message to {0}: {1}")]
    SocketSendError(String, Box<dyn std::error::Error>),

    #[error("Failed to receive UDP message: {0}")]
    SocketReceiveError(Box<dyn std::error::Error>),

    #[error("Generic resolver error: {0}")]
    GenericError(String)
}

struct DnsResolver {
    resolver: String,
    socket: UdpSocket,
}

impl DnsResolver {
    fn new(resolver: String) -> Result<DnsResolver, ResolverError> {
        Ok(DnsResolver {
            resolver,
            // Bind to a random port on all interfaces. Don't bind to localhost, as you then can't send messages to any other servers (duh!)
            socket: UdpSocket::bind("0.0.0.0:0").map_err(|e| ResolverError::SocketBindError(Box::new(e)))?,
        })
    }

    fn resolve(&self, message: DnsMessage) -> Result<DnsMessage, ResolverError> {
        println!("Sending DNS query to resolver {}: {}", self.resolver, message);
        match message.to_bytes() {
            Ok(bytes) => {
                self.socket.send_to(&bytes, &self.resolver).map_err(|e| {
                    eprintln!("Failed to send UDP message to {}: {}", self.resolver, e);
                    ResolverError::SocketSendError(self.resolver.clone(), Box::new(e))
                })?;
            }
            Err(e) => {
                return Err(ResolverError::GenericError(format!("Failed to convert message to bytes: {}", e)));
            }
        }
        let mut recv_buffer = [0; 512];
        match self.socket.recv_from(&mut recv_buffer) {
            Ok((size, _)) => {
                let (message, _) = match DnsMessage::from_bytes(&recv_buffer[..size]) {
                    Ok(result) => result,
                    Err(e) => {
                        return Err(ResolverError::GenericError(format!("Failed to parse message: {}", e)));
                    }
                };
                println!("Resolver received message: {}", message);
                Ok(message)
            },
            Err(e) => {
                Err(ResolverError::SocketReceiveError(Box::new(e)))
            }
        }
    }
}

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(short, long)]
    resolver: String,
}

fn main() {
    // You can use print statements as follows for debugging, they'll be visible when running tests.
    println!("Logs from your program will appear here!");

    let args: Args = Args::parse();
    println!("{:?}", args);

    let resolver = match DnsResolver::new(args.resolver) {
        Ok(resolver) => resolver,
        Err(e) => {
            eprintln!("Failed to create resolver: {}", e);
            std::process::exit(1);
        }
    };

    let udp_socket = match UdpSocket::bind("127.0.0.1:2053") {
        Ok(socket) => socket,
        Err(e) => {
            eprintln!("Failed to bind to UDP socket: {}", e);
            std::process::exit(1);
        }
    };
    let mut buf = [0; 512];

    loop {
        match udp_socket.recv_from(&mut buf) {
            Ok((size, source)) => {
                println!("Received {} bytes from {}", size, source);
                let mut bytes_processed = 0;
                while bytes_processed < size {
                    let (message, consumed) = match DnsMessage::from_bytes(&buf[bytes_processed..size]) {
                        Ok(result) => result,
                        Err(e) => {
                            eprintln!("Failed to parse message: {}", e);
                            break;
                        }
                    };
                    println!("Received Message from {} bytes:\n {}", consumed, message);
                    bytes_processed += consumed;

                    if message.header.qr_indicator == QR::Query && message.header.question_count > 0 {
                        // handle message
                        match create_response(message, &resolver) {
                            Ok(response) => {
                                println!("Sending response to {}: {}", source, response);
                                match response.to_bytes() {
                                    Ok(response_bytes) => {
                                        match udp_socket.send_to(response_bytes.as_ref(), source) {
                                            Ok(_) => println!("Response sent successfully"),
                                            Err(e) => eprintln!("Failed to send response: {}", e),
                                        }
                                    },
                                    Err(e) => eprintln!("Failed to serialise: {}", e),
                                }

                            },
                            Err(e) => eprintln!("Failed to create response: {}", e),
                        }
                    } else {
                        println!("Received non-query message. Ignoring");
                    }
                }
            }
            Err(e) => {
                eprintln!("Error receiving data: {}", e);
                break;
            }
        }
    }
}

/// Parses a DNS label from bytes and returns the label and the number of bytes processed.
/// Return the labels and the number of bytes processed
fn get_labels(bytes: &[u8], start: usize) -> Result<(Vec<String>, usize), DnsError> {
    if bytes.is_empty() {
        return Err(DnsError::LabelFormatError("DNS label bytes cannot be empty".to_string()));
    }
    let mut labels = vec![];
    let mut index = start;
    loop {
        if index >= bytes.len() {
            return Err(DnsError::LabelMissingNullTerminator);
        }
        let label_length = bytes[index];
        // If the first two bits are 11, then the label is compressed.
        if label_length & 0b1100_0000 == 0b1100_0000 {
            let pointer = u16::from_be_bytes([bytes[index] & 0b0011_1111, bytes[index + 1]]);
            let pointer_labels = get_labels(bytes, pointer as usize)?;
            labels.extend_from_slice(pointer_labels.0.as_slice());
            index += 2;
            break;
        } else {
            index += 1;
            if label_length == 0 {
                break;
            }
            let label =  String::from_utf8_lossy(&bytes[index..index + label_length as usize]).to_string();
            labels.push(label);
            index += label_length as usize;
        }
    }
    // we have to make sure we return the index minus the start position
    Ok((labels, index-start))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::{get_labels, DnsClass, DnsError, DnsMessage, DnsQuestion, DnsResolver, DnsResourceRecord, DnsType, RCode, QR};

    #[test]
    fn testing_labels() {
        let input = &[0x03, b'w', b'e', b'b', 0x06, b'g', b'o', b'o', b'g', b'l', b'e', 0x03, b'c', b'o', b'm', 0];
        let result = get_labels(input, 0);
        assert!(result.is_ok());
        if let Ok((labels, bytes_processed)) = result {
            assert_eq!(labels, vec!["web".to_string(), "google".to_string(), "com".to_string()]);
            assert_eq!(bytes_processed, input.len());
        }
    }

    #[test]
    fn testing_labels_compressed() {
        // Note the last two bytes. The first one with 11 leading bits indicates compression. The following 14 bits are the pointer to the compressed label.
        let input = &[0x03, b'w', b'e', b'b', 0x06, b'g', b'o', b'o', b'g', b'l', b'e', 0x03, b'c', b'o', b'm', 0, 0b1100_0000, 0b0000_0100];
        let result = get_labels(input, 16);
        assert!(result.is_ok());
        if let Ok((labels, _)) = result {
            assert_eq!(labels, vec!["google".to_string(), "com".to_string()]);
        }
    }

    #[test]
    fn testing_question_from_bytes_too_short() {
        let input = &[];
        let result = DnsQuestion::from_bytes(input, 0);
        assert!(result.is_err());
        assert!(matches!(result, Err(DnsError::BufferTooShort)));
    }

    #[test]
    fn testing_question_from_bytes_spare_bytes() {
        let input = &[0x03, b'w', b'e', b'b', 0x06, b'g', b'o', b'o', b'g', b'l', b'e', 0x03, b'c', b'o', b'm', 0, // name
            0x00, 0x01, // record type
            0x00, 0x01, // class
            0xab, 0xcd, 0xef // Random extra data
        ];
        let result = DnsQuestion::from_bytes(input, 0);
        assert!(result.is_ok());
        if let Ok((question, bytes_processed)) = result {
            assert_eq!(question.name, vec!["web".to_string(), "google".to_string(), "com".to_string()]);
            assert_eq!(question.record_type, DnsType::A);
            assert_eq!(question.record_class, DnsClass::IN);
            assert_eq!(bytes_processed, 20);
            // Making sure the bytes_processed is at the correct place in the car
            assert_eq!(input[bytes_processed..], [0xab, 0xcd, 0xef]);
        }
    }

    #[test]
    fn testing_answer_from_bytes() {
        let input = &[0x03, b'w', b'e', b'b', 0x06, b'g', b'o', b'o', b'g', b'l', b'e', 0x03, b'c', b'o', b'm', 0, // name
            0x00, 0x01, // record type
            0x00, 0x01, // class
            0x00, 0x00, 0x0e, 0x10, // ttl
            0x00, 0x03, // data length
            b'h', b'i', b'!' // data
        ];
        if let Ok((answer, bytes_processed)) = DnsResourceRecord::from_bytes(input, 0) {
            assert_eq!(answer.name, vec!["web".to_string(), "google".to_string(), "com".to_string()]);
            assert_eq!(answer.record_type, DnsType::A);
            assert_eq!(answer.class, DnsClass::IN);
            assert_eq!(answer.ttl, 3600);
            assert_eq!(answer.data_length, 3);
            assert_eq!(answer.data, vec!(b'h', b'i', b'!'));
            assert_eq!(bytes_processed, input.len());
        }

    }

    #[test]
    fn test_recursive_resolution() {
        let resolver = DnsResolver::new("8.8.8.8:53".to_string()).unwrap();

        let question = DnsQuestion {
            name: vec!["lewisboon".to_string(), "co".to_string(), "uk".to_string()],
            record_type: DnsType::A,
            record_class: DnsClass::IN,
        };

        let message = DnsMessage::new_query(vec![question]);

        let result = resolver.resolve(message).unwrap();

        assert_eq!(result.header.qr_indicator, QR::Response);
        assert_eq!(result.header.response_code, RCode::NoError);
        assert_eq!(result.header.recursion_available, true);
        assert!(result.header.answer_record_count >= 1);

    }

}