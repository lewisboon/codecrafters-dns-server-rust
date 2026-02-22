use std::fmt::Display;
#[allow(unused_imports)]
use std::net::UdpSocket;
use bytes::BytesMut;

struct DnsHeader {
    bytes: [u8; 12]
}

impl DnsHeader {
    // Creates a new DNS header with the aligned fields.
    //
    // https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1
    //
    // There are 5 16-bit fields in the header. The remaining 16-bits is split into the following:
    // 1 1111 1 1 1    1 111 1111
    // │ │    │ │ │    │ │   └ RCODE
    // │ │    │ │ │    │ └ Z
    // │ │    │ │ │    └ RA
    // │ │    │ │ └ RD
    // │ │    │ └ TC
    // │ │    └ AA
    // │ └ OPCODE
    // └ QR
    // Packet ID (ID) = 16 bits
    // Query/response indicator (QR) = 1 bit
    // Operaction code (OPCODE) = 4 bits
    // Authoritative answer (AA) = 1 bit
    // Truncation (TC) = 1 bit
    // Recursion desired  (RD) = 1 bit
    // Recursion available (RA) = 1 bit
    // Reserved (Z) = 3 bits
    // Response code (RCODE) = 4 bits
    // Question count (QDCOUNT) = 16 bits
    // Answer record count (ANCOUNT) = 16 bits
    // Authority record count (NSCOUNT) = 16 bits
    // Additional record count (ARCOUNT) = 16 bits
    fn new(packet_id: u16,
           qr_indicator: bool, opcode: u8, authoritative_answer: bool, truncation: bool, recursion_desired: bool,
           recursion_available: bool, reserved: u8, response_code: u8,
           question_count: u16,
           answer_record_count: u16,
           authority_record_count: u16,
           additional_record_count: u16) -> DnsHeader {
        let mut result = [0; 12];

        result[0..2].copy_from_slice(&packet_id.to_be_bytes());

        // Within a single byte we have q/r indicator (1bit), opcode (4bits), authoritative answer (1bit), truncation (1bit), recursion desired (1bit)
        // ABBBBCDE
        // A = Query/Response Indicator
        // B = Opcode
        // C = Authoritative Answer
        // D = Truncation
        // E = Recursion Desired
        result[2] = if qr_indicator { 0b1000_0000 } else { 0 };
        if opcode > 15 { panic!("Opcode must be less than 16"); } else { result[2] |= opcode << 3 };
        result[2] |= if authoritative_answer { 0b0000_0100 } else { 0 };
        result[2] |= if truncation { 0b0000_0010 } else { 0 };
        result[2] |= if recursion_desired { 0b0000_0001 } else { 0 };

        result[3] = if recursion_available { 0b1000_0000 } else { 0 };
        if reserved > 7 { panic!("Reserved must be less than 8 (3 bits"); } else { result[3] |= reserved << 4 };
        if response_code > 15 { panic!("Response code must be less than 16"); } else { result[3] |= response_code };

        result[4..6].copy_from_slice(&question_count.to_be_bytes());
        result[6..8].copy_from_slice(&answer_record_count.to_be_bytes());
        result[8..10].copy_from_slice(&authority_record_count.to_be_bytes());
        result[10..12].copy_from_slice(&additional_record_count.to_be_bytes());

        DnsHeader { bytes: result }
    }

    fn from_bytes(bytes: [u8; 12]) -> DnsHeader {
        DnsHeader { bytes }
    }
}

impl DnsHeader {
    fn get_packet_id(&self) -> u16 {
        u16::from_be_bytes([self.bytes[0], self.bytes[1]])
    }

    fn get_qr_indicator(&self) -> bool {
        self.bytes[2] & 0b1000_0000 != 0
    }

    fn get_opcode(&self) -> u8 {
        (self.bytes[2] >> 3) & 0b0000_1111
    }

    fn get_authoritative_answer(&self) -> bool {
        self.bytes[2] & 0b0000_0100 != 0
    }

    fn get_truncation(&self) -> bool {
        self.bytes[2] & 0b0000_0010 != 0
    }

    fn get_recursion_desired(&self) -> bool {
        self.bytes[2] & 0b0000_0001 != 0
    }

    fn get_recursion_available(&self) -> bool {
        self.bytes[3] & 0b1000_0000 != 0
    }

    fn get_reserved(&self) -> u8 {
        (self.bytes[3] >> 4) & 0b0000_0011
    }

    fn get_response_code(&self) -> u8 {
        self.bytes[3] & 0b0000_1111
    }

    fn get_question_count(&self) -> u16 {
        u16::from_be_bytes([self.bytes[4], self.bytes[5]])
    }

    fn get_answer_record_count(&self) -> u16 {
        u16::from_be_bytes([self.bytes[6], self.bytes[7]])
    }

    fn get_authority_record_count(&self) -> u16 {
        u16::from_be_bytes([self.bytes[8], self.bytes[9]])
    }

    fn get_additional_record_count(&self) -> u16 {
        u16::from_be_bytes([self.bytes[10], self.bytes[11]])
    }
}

impl Display for DnsHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Header[{}|{}|{}|Authoritative Answer: {}|Truncation: {}|Recursion Desired: {}|Recursion Available: {}|Reserved: {}|Response Code: {}|Question Count: {}|Answer Record Count: {}|Authority Record Count: {}|Additional Record Count: {}]",
               self.get_packet_id(), if self.get_qr_indicator() { "RESPONSE" } else { "QUERY" }, self.get_opcode(), self.get_authoritative_answer(), self.get_truncation(), self.get_recursion_desired(), self.get_recursion_available(), self.get_reserved(), self.get_response_code(), self.get_question_count(), self.get_answer_record_count(), self.get_authority_record_count(), self.get_additional_record_count())
    }
}

struct DnsQuestion {
    name: Vec<String>,
    record_type: u16,
    record_class: u16,
}

impl DnsQuestion {
    fn new(name: Vec<String>, record_type: u16, record_class: u16) -> DnsQuestion {
        DnsQuestion { name, record_type, record_class }
    }

    /// Parses a DNS question from a byte slice
    fn from_bytes(bytes: &[u8]) -> DnsQuestion {
        let mut labels = vec![];
        let mut index = 0;
        loop {
            let label_length = bytes[index] as u8;
            if label_length == 0 {
                break;
            }
            let label =  String::from_utf8_lossy(&bytes[index + 1..index + 1 + label_length as usize]).to_string();
            labels.push(label);
            index += 1 + label_length as usize;
        }

        let record_type = u16::from_be_bytes([bytes[index + 1 + labels.len() as usize], bytes[index + 2 + labels.len() as usize]]);
        let record_class = u16::from_be_bytes([bytes[index + 3 + labels.len() as usize], bytes[index + 4 + labels.len() as usize]]);
        DnsQuestion { name: labels, record_type, record_class }
    }

    fn to_bytes(self) -> Vec<u8> {
        let mut bytes = vec![];
        for label in &self.name {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes.extend_from_slice(&self.record_type.to_be_bytes());
        bytes.extend_from_slice(&self.record_class.to_be_bytes());
        bytes
    }
}

impl Display for DnsQuestion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Question[{}|{}|{}]", self.name.join("."), self.record_type, self.record_class)
    }
}

struct DnsAnswer {
    name: Vec<String>,
    record_type: u16,
    class: u16,
    ttl: u32,
    data_length: u16,
    data: Vec<u8>
}

impl DnsAnswer {
    fn new(name: Vec<String>, record_type: u16, class: u16, ttl: u32, data_length: u16, data: Vec<u8>) -> DnsAnswer {
        DnsAnswer { name, record_type, class, ttl, data_length, data }
    }

    fn to_bytes(self) -> Vec<u8> {
        let mut bytes = vec![];
        for label in self.name {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes.extend_from_slice(&self.record_type.to_be_bytes());
        bytes.extend_from_slice(&self.class.to_be_bytes());
        bytes.extend_from_slice(&self.ttl.to_be_bytes());
        bytes.extend_from_slice(&self.data_length.to_be_bytes());
        bytes.extend_from_slice(&self.data);
        bytes
    }
}

impl Display for DnsAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Answer[{}|{}|{}|{}|{}]", self.name.join("."), self.record_type, self.class, self.ttl, self.data_length)
    }
}

fn main() {
    // You can use print statements as follows for debugging, they'll be visible when running tests.
    println!("Logs from your program will appear here!");

    let udp_socket = UdpSocket::bind("127.0.0.1:2053").expect("Failed to bind to address");
    let mut buf = [0; 512];

    loop {
        match udp_socket.recv_from(&mut buf) {
            Ok((size, source)) => {
                println!("Received {} bytes from {}", size, source);
                let header_bytes: [u8; 12] = buf[0..12].try_into().expect("Invalid header length");
                let header = DnsHeader::from_bytes(header_bytes);
                println!("Received Header: {}", header);
                if header.get_qr_indicator() == false && header.get_question_count() > 0 {
                    let question = DnsQuestion::from_bytes(&buf[12..]);
                    println!("Received Question: {}", question);
                }

                let response = DnsHeader::new(1234, true, 0, false, false, false, false, 0, 0, 1, 1, 0, 0);
                let question_section = DnsQuestion::new(vec!("codecrafters".to_string(), "io".to_string()), 1, 1);
                let answer_section = DnsAnswer::new(vec!("codecrafters".to_string(), "io".to_string()), 1, 1, 3600, 4, vec!(0x01, 0x02, 0x03, 0x04));
                println!("Sending Response: {}", response);
                println!("Sending Question: {}", question_section);
                println!("Sending Answer: {}", answer_section);

                let mut response_bytes = BytesMut::with_capacity(512);
                response_bytes.extend_from_slice(&response.bytes);
                response_bytes.extend_from_slice(question_section.to_bytes().as_slice());
                response_bytes.extend_from_slice(answer_section.to_bytes().as_slice());

                udp_socket
                    .send_to(response_bytes.iter().as_slice(), source)
                    .expect("Failed to send response");
            }
            Err(e) => {
                eprintln!("Error receiving data: {}", e);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{DnsHeader};

    #[test]
    fn testing_representation() {
        let header = DnsHeader::new(1234, true, 0, false, false, false, false, 0, 0, 0, 0, 0, 0);

        for byte in header.bytes.iter() {
            println!("{:08b}", byte);
        }
    }

    #[test]
    fn testing_stuff() {
        let mut byte: u8 = 0;
        // byte |= 1 << 7;
        // byte |= 0 << 3;
        byte |= true as u8;
        println!("Shifted bytes: {:08b}", byte);
    }
}