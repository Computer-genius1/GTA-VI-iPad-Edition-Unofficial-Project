import Foundation

/// A deliberately small, interpreter-only x86-64 subset.
/// It executes caller-provided synthetic bytes, never a selected PE file.
/// No JIT, executable memory, native code loading, or game code is involved.
struct X64Sandbox {
    enum Register: Int, CaseIterable {
        case rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi
        case r8, r9, r10, r11, r12, r13, r14, r15

        var name: String {
            switch self {
            case .rax: return "RAX"
            case .rcx: return "RCX"
            case .rdx: return "RDX"
            case .rbx: return "RBX"
            case .rsp: return "RSP"
            case .rbp: return "RBP"
            case .rsi: return "RSI"
            case .rdi: return "RDI"
            case .r8: return "R8"
            case .r9: return "R9"
            case .r10: return "R10"
            case .r11: return "R11"
            case .r12: return "R12"
            case .r13: return "R13"
            case .r14: return "R14"
            case .r15: return "R15"
            }
        }
    }

    struct Result {
        let registers: [UInt64]
        let instructionsExecuted: Int
        let stoppedByReturn: Bool

        subscript(_ register: Register) -> UInt64 {
            registers[register.rawValue]
        }
    }

    enum SandboxError: LocalizedError {
        case emptyProgram
        case programTooLarge
        case instructionLimit
        case truncatedInstruction
        case unsupportedInstruction(String)
        case unsupportedAddressingMode
        case missingReturn

        var errorDescription: String? {
            switch self {
            case .emptyProgram:
                return "The synthetic program is empty."
            case .programTooLarge:
                return "The synthetic program exceeds the 4 KiB safety limit."
            case .instructionLimit:
                return "Execution stopped at the instruction safety limit."
            case .truncatedInstruction:
                return "The program ends in the middle of an instruction."
            case .unsupportedInstruction(let detail):
                return "Unsupported x86-64 instruction: \(detail)"
            case .unsupportedAddressingMode:
                return "Only register-to-register operands are supported."
            case .missingReturn:
                return "The program did not reach a RET instruction."
            }
        }
    }

    static let maximumProgramBytes = 4_096
    static let maximumInstructions = 256

    /// Executes a tiny, bounded instruction subset against an isolated register file.
    /// Memory operands, branches, calls, syscalls, privileged instructions and PE loading
    /// are intentionally not implemented.
    static func execute(_ bytes: [UInt8]) throws -> Result {
        guard !bytes.isEmpty else { throw SandboxError.emptyProgram }
        guard bytes.count <= maximumProgramBytes else { throw SandboxError.programTooLarge }

        var registers = Array(repeating: UInt64.zero, count: 16)
        var ip = 0
        var executed = 0

        while ip < bytes.count {
            guard executed < maximumInstructions else { throw SandboxError.instructionLimit }
            let instructionStart = ip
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
                return Result(registers: registers, instructionsExecuted: executed, stoppedByReturn: true)
            }

            if opcode >= 0xB8 && opcode <= 0xBF && (rex & 0x08) != 0 {
                let lowRegister = Int(opcode - 0xB8)
                let registerIndex = lowRegister + ((rex & 0x01) == 0 ? 0 : 8)
                let immediate = try readUInt64(bytes, at: &ip)
                registers[registerIndex] = immediate
                executed += 1
                continue
            }

            guard (opcode == 0x89 || opcode == 0x8B || opcode == 0x01 ||
                   opcode == 0x29 || opcode == 0x31), (rex & 0x08) != 0 else {
                let shown = String(format: "0x%02X at byte %d", opcode, instructionStart)
                throw SandboxError.unsupportedInstruction(shown)
            }

            let modRM = try readByte(bytes, at: &ip)
            let mode = modRM >> 6
            guard mode == 0b11 else { throw SandboxError.unsupportedAddressingMode }

            let regField = Int((modRM >> 3) & 0x07) + ((rex & 0x04) == 0 ? 0 : 8)
            let rmField = Int(modRM & 0x07) + ((rex & 0x01) == 0 ? 0 : 8)

            switch opcode {
            case 0x89: // MOV r/m64, r64
                registers[rmField] = registers[regField]
            case 0x8B: // MOV r64, r/m64
                registers[regField] = registers[rmField]
            case 0x01: // ADD r/m64, r64
                registers[rmField] = registers[rmField] &+ registers[regField]
            case 0x29: // SUB r/m64, r64
                registers[rmField] = registers[rmField] &- registers[regField]
            case 0x31: // XOR r/m64, r64
                registers[rmField] ^= registers[regField]
            default:
                throw SandboxError.unsupportedInstruction(String(format: "0x%02X", opcode))
            }

            executed += 1
        }

        throw SandboxError.missingReturn
    }

    /// Runs original synthetic instruction sequences that exercise supported operations.
    static func runSelfTests() -> [SelfTest] {
        let cases: [(String, [UInt8], Register, UInt64)] = [
            ("MOV immediate + ADD", [
                0x48, 0xB8, 5, 0, 0, 0, 0, 0, 0, 0,
                0x48, 0xBB, 7, 0, 0, 0, 0, 0, 0, 0,
                0x48, 0x01, 0xD8, 0xC3
            ], .rax, 12),
            ("MOV immediate + SUB", [
                0x48, 0xB8, 12, 0, 0, 0, 0, 0, 0, 0,
                0x48, 0xBB, 7, 0, 0, 0, 0, 0, 0, 0,
                0x48, 0x29, 0xD8, 0xC3
            ], .rax, 5),
            ("MOV immediate + XOR", [
                0x48, 0xB8, 15, 0, 0, 0, 0, 0, 0, 0,
                0x48, 0xBB, 10, 0, 0, 0, 0, 0, 0, 0,
                0x48, 0x31, 0xD8, 0xC3
            ], .rax, 5),
            ("Register-to-register MOV", [
                0x48, 0xB8, 42, 0, 0, 0, 0, 0, 0, 0,
                0x48, 0x89, 0xC3, 0xC3
            ], .rbx, 42)
        ]

        return cases.map { item in
            let (name, bytes, register, expected) = item
            do {
                let result = try execute(bytes)
                let actual = result[register]
                return SelfTest(
                    name: name,
                    passed: result.stoppedByReturn && actual == expected,
                    detail: "\(register.name) = \(actual) (expected \(expected)); \(result.instructionsExecuted) instructions"
                )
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
        guard bytes.count - index >= 8 else { throw SandboxError.truncatedInstruction }
        var value: UInt64 = 0
        for shift in 0..<8 {
            value |= UInt64(bytes[index + shift]) << (shift * 8)
        }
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
