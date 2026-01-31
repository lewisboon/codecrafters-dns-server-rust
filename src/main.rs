#[allow(unused_imports)]
use std::net::UdpSocket;

struct DnsHeader {
    bytes: [u8; 12]
}

impl DnsHeader {
    // Creates a new DNS header with the aligned fields.
    //
    // Packet ID = 16 bits
    // Query/response indicator = 1 bit
    // Opcode = 4 bits
    // Authoritative answer = 1 bit
    // Truncation = 1 bit
    // Recursion desired = 1 bit
    // Recursion available = 1 bit
    // Reserved = 3 bits
    // Response code = 4 bits
    // Question count = 16 bits
    // Answer record count = 16 bits
    // Authority record count = 16 bits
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
                let response = DnsHeader::new(1234, true, 0, false, false, false, false, 0, 0, 0, 0, 0, 0);
                udp_socket
                    .send_to(&response.bytes, source)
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