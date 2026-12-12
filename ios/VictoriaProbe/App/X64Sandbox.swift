import Foundation

/// A bounded interpreter for a deliberately small x86-64 subset.
/// It accepts only caller-provided synthetic byte sequences, never PE files.
struct X64Sandbox {
    enum Register: Int, CaseIterable {
        case rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi
        case r8, r9, r10, r11, r12, r13, r14, r15

        var name: String {
            ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
             "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"][rawValue]
        }
    }

    struct Result {
        let registers: [UInt64]
        let instructionsExecuted: Int
        let stoppedByReturn: Bool
        let zeroFlag: Bool
        subscript(_ register: Register) -> UInt64 { registers[register.rawValue] }
    }

    enum SandboxError: LocalizedError {
        case emptyProgram, programTooLarge, instructionLimit, truncatedInstruction
        case unsupportedInstruction(String), unsupportedAddressingMode, missingReturn
        case invalidBranchTarget, stackUnderflow, stackOverflow

        var errorDescription: String? {
            switch self {
            case .emptyProgram: return "The synthetic program is empty."
            case .programTooLarge: return "The synthetic program exceeds the 4 KiB safety limit."
            case .instructionLimit: return "Execution stopped at the instruction safety limit."
            case .truncatedInstruction: return "The program ends in the middle of an instruction."
            case .unsupportedInstruction(let detail): return "Unsupported x86-64 instruction: \(detail)"
            case .unsupportedAddressingMode: return "Only register-to-register operands are supported."
            case .missingReturn: return "The program did not reach a RET instruction."
            case .invalidBranchTarget: return "A branch target is outside the synthetic program."
            case .stackUnderflow: return "The synthetic stack is empty."
            case .stackOverflow: return "The synthetic stack reached its safety limit."
            }
        }
    }

    static let maximumProgramBytes = 4_096
    static let maximumInstructions = 256
    static let maximumStackEntries = 256

    /// Supported: 64-bit MOV immediate/register, ADD, SUB, XOR, CMP,
    /// short JMP/JZ/JNZ, PUSH/POP register, NOP and RET.
    /// The stack is isolated interpreter storage. General memory operands,
    /// calls, syscalls, flags other than ZF, exceptions and PE loading are absent.
    static func execute(_ bytes: [UInt8]) throws -> Result {
        guard !bytes.isEmpty else { throw SandboxError.emptyProgram }
        guard bytes.count <= maximumProgramBytes else { throw SandboxError.programTooLarge }

        var registers = Array(repeating: UInt64.zero, count: 16)
        var stack: [UInt64] = []
        var ip = 0
        var executed = 0
        var zeroFlag = false

        func updateStackPointer() {
            registers[Register.rsp.rawValue] = UInt64(maximumStackEntries - stack.count) * 8
        }

        while ip < bytes.count {
            guard executed < maximumInstructions else { throw SandboxError.instructionLimit }
            let start = ip
            var rex: UInt8 = 0
            if bytes[ip] >= 0x40 && bytes[ip] <= 0x4F {
                rex = bytes[ip]
                ip += 1
                guard ip < bytes.count else { throw SandboxError.truncatedInstruction }
            }

            let opcode = bytes[ip]
            ip += 1

            if opcode == 0x90 && rex == 0 {
                executed += 1
                continue
            }
            if opcode == 0xC3 && rex == 0 {
                executed += 1
                return Result(registers: registers, instructionsExecuted: executed,
                              stoppedByReturn: true, zeroFlag: zeroFlag)
            }

            // PUSH/POP register (including R8-R15 via REX.B).
            if rex == 0 && opcode >= 0x50 && opcode <= 0x5F {
                let index = Int(opcode & 0x07)
                if opcode <= 0x57 {
                    guard stack.count < maximumStackEntries else { throw SandboxError.stackOverflow }
                    stack.append(registers[index])
                } else {
                    guard let value = stack.popLast() else { throw SandboxError.stackUnderflow }
                    registers[index] = value
                }
                updateStackPointer()
                executed += 1
                continue
            }
            if (opcode >= 0x50 && opcode <= 0x5F) && (rex & 0x0F) == 1 {
                let index = Int(opcode & 0x07) + 8
                if opcode <= 0x57 {
                    guard stack.count < maximumStackEntries else { throw SandboxError.stackOverflow }
                    stack.append(registers[index])
                } else {
                    guard let value = stack.popLast() else { throw SandboxError.stackUnderflow }
                    registers[index] = value
                }
                updateStackPointer()
                executed += 1
                continue
            }

            // MOV r64, imm64.
            if opcode >= 0xB8 && opcode <= 0xBF && (rex & 0x08) != 0 {
                let index = Int(opcode - 0xB8) + ((rex & 0x01) == 0 ? 0 : 8)
                registers[index] = try readUInt64(bytes, at: &ip)
                executed += 1
                continue
            }

            // Short relative branches. Displacement is relative to the next instruction.
            if (opcode == 0xEB || opcode == 0x74 || opcode == 0x75) && rex == 0 {
                let displacement = Int(Int8(bitPattern: try readByte(bytes, at: &ip)))
                let shouldBranch = opcode == 0xEB || (opcode == 0x74 && zeroFlag) ||
                                   (opcode == 0x75 && !zeroFlag)
                if shouldBranch {
                    let target = ip + displacement
                    guard target >= 0 && target < bytes.count else { throw SandboxError.invalidBranchTarget }
                    ip = target
                }
                executed += 1
                continue
            }

            guard (opcode == 0x89 || opcode == 0x8B || opcode == 0x01 ||
                   opcode == 0x29 || opcode == 0x31 || opcode == 0x39 ||
                   opcode == 0x3B), (rex & 0x08) != 0 else {
                throw SandboxError.unsupportedInstruction(String(format: "0x%02X at byte %d", opcode, start))
            }

            let modRM = try readByte(bytes, at: &ip)
            guard (modRM >> 6) == 0b11 else { throw SandboxError.unsupportedAddressingMode }
            let reg = Int((modRM >> 3) & 7) + ((rex & 0x04) == 0 ? 0 : 8)
            let rm = Int(modRM & 7) + ((rex & 0x01) == 0 ? 0 : 8)
            let left = registers[rm]
            let right = registers[reg]

            switch opcode {
            case 0x89: registers[rm] = right
            case 0x8B: registers[reg] = left
            case 0x01:
                let (value, overflow) = left.addingReportingOverflow(right)
                registers[rm] = value
                zeroFlag = value == 0
                _ = overflow
            case 0x29:
                let value = left &- right
                registers[rm] = value
                zeroFlag = value == 0
            case 0x31:
                let value = left ^ right
                registers[rm] = value
                zeroFlag = value == 0
            case 0x39: zeroFlag = left == right
            case 0x3B: zeroFlag = right == left
            default: throw SandboxError.unsupportedInstruction(String(format: "0x%02X", opcode))
            }
            executed += 1
        }
        throw SandboxError.missingReturn
    }

    static func runSelfTests() -> [SelfTest] {
        let cases: [(String, [UInt8], Register, UInt64)] = [
            ("MOV immediate + ADD", [0x48,0xB8,5,0,0,0,0,0,0,0, 0x48,0xBB,7,0,0,0,0,0,0,0, 0x48,0x01,0xD8,0xC3], .rax, 12),
            ("MOV immediate + SUB", [0x48,0xB8,12,0,0,0,0,0,0,0, 0x48,0xBB,7,0,0,0,0,0,0,0, 0x48,0x29,0xD8,0xC3], .rax, 5),
            ("MOV immediate + XOR", [0x48,0xB8,15,0,0,0,0,0,0,0, 0x48,0xBB,10,0,0,0,0,0,0,0, 0x48,0x31,0xD8,0xC3], .rax, 5),
            ("Register-to-register MOV", [0x48,0xB8,42,0,0,0,0,0,0,0, 0x48,0x89,0xC3,0xC3], .rbx, 42),
            // CMP RAX,RBX; JZ +2; MOV RAX,1; RET; MOV RAX,2; RET
            ("CMP + conditional branch", [0x48,0xB8,9,0,0,0,0,0,0,0, 0x48,0xBB,9,0,0,0,0,0,0,0, 0x48,0x39,0xD8,0x74,0x0A, 0x48,0xB8,1,0,0,0,0,0,0,0,0xC3, 0x48,0xB8,2,0,0,0,0,0,0,0,0xC3], .rax, 2),
            ("PUSH + POP register", [0x48,0xB8,42,0,0,0,0,0,0,0, 0x50,0x48,0xB8,0,0,0,0,0,0,0,0, 0x58,0xC3], .rax, 42)
        ]
        return cases.map { item in
            let (name, bytes, register, expected) = item
            do {
                let result = try execute(bytes)
                let actual = result[register]
                return SelfTest(name: name, passed: result.stoppedByReturn && actual == expected,
                                detail: "\(register.name) = \(actual) (expected \(expected)); \(result.instructionsExecuted) instructions")
            } catch {
                return SelfTest(name: name, passed: false, detail: error.localizedDescription)
            }
        }
    }

    private static func readByte(_ bytes: [UInt8], at index: inout Int) throws -> UInt8 {
        guard index < bytes.count else { throw SandboxError.truncatedInstruction }
        defer { index += 1 }
        return bytes[index]
    }

    private static func readUInt64(_ bytes: [UInt8], at index: inout Int) throws -> UInt64 {
        guard index <= bytes.count && bytes.count - index >= 8 else { throw SandboxError.truncatedInstruction }
        var value: UInt64 = 0
        for shift in 0..<8 { value |= UInt64(bytes[index + shift]) << (shift * 8) }
        index += 8
        return value
    }
}

struct SelfTest: Identifiable {
    let name: String
    let passed: Bool
    let detail: String
    var id: String { name }
}
