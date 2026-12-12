import Foundation

@main
enum X64SandboxTests {
    static func main() {
        let selfTests = X64Sandbox.runSelfTests()
        for test in selfTests {
            print("\(test.passed ? "PASS" : "FAIL"): \(test.name) — \(test.detail)")
        }
        require(selfTests.allSatisfy(\.passed), "Built-in arithmetic/register self-tests failed")

        expectFailure("empty input", bytes: []) { error in
            if case X64Sandbox.SandboxError.emptyProgram = error { return true }
            return false
        }
        expectFailure("truncated MOV immediate", bytes: [0x48, 0xB8, 0x01]) { error in
            if case X64Sandbox.SandboxError.truncatedInstruction = error { return true }
            return false
        }
        expectFailure("unsupported instruction", bytes: [0xCC]) { error in
            if case X64Sandbox.SandboxError.unsupportedInstruction = error { return true }
            return false
        }
        expectFailure("missing RET", bytes: [0x90]) { error in
            if case X64Sandbox.SandboxError.missingReturn = error { return true }
            return false
        }
        expectFailure("stack underflow", bytes: [0x58, 0xC3]) { error in
            if case X64Sandbox.SandboxError.stackUnderflow = error { return true }
            return false
        }
        expectFailure("out-of-range branch", bytes: [0xEB, 0x7F, 0xC3]) { error in
            if case X64Sandbox.SandboxError.invalidBranchTarget = error { return true }
            return false
        }
        expectFailure("program-size limit", bytes: Array(repeating: 0x90, count: X64Sandbox.maximumProgramBytes + 1)) { error in
            if case X64Sandbox.SandboxError.programTooLarge = error { return true }
            return false
        }
        expectFailure("instruction-count limit", bytes: Array(repeating: 0x90, count: X64Sandbox.maximumInstructions + 1) + [0xC3]) { error in
            if case X64Sandbox.SandboxError.instructionLimit = error { return true }
            return false
        }

        print("All x86-64 sandbox tests passed.")
    }

    private static func expectFailure(
        _ name: String,
        bytes: [UInt8],
        matching predicate: (X64Sandbox.SandboxError) -> Bool
    ) {
        do {
            _ = try X64Sandbox.execute(bytes)
            fatalError("FAIL: \(name) unexpectedly succeeded")
        } catch let error as X64Sandbox.SandboxError {
            require(predicate(error), "FAIL: \(name) returned unexpected error: \(error)")
            print("PASS: \(name)")
        } catch {
            fatalError("FAIL: \(name) returned non-sandbox error: \(error)")
        }
    }

    private static func require(_ condition: Bool, _ message: String) {
        guard condition else { fatalError(message) }
    }
}
