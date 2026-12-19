import Foundation

/// A bounded interpreter for a deliberately small x86-64 subset.
/// It accepts bounded instruction windows, including multi-page executable windows fetched from a sparse PE guest image.
/// Current tested coverage includes one-operand MUL/IMUL, CBW/CWDE/CDQE, CWD/CDQ/CQO, LEAVE,
/// ADC/SBB, parity-aware conditional execution, and the previously implemented PE startup subset.
/// Full-width multiply and accumulator sign-extension paths are covered by register and mapped-memory tests.
protocol X64MemoryAccess {
    var gsBaseAddress: UInt64? { get }
    var guestWorkingSetUsedBytes: UInt64 { get }
    func readUInt8(at address: UInt64) throws -> UInt8
    func readUInt16(at address: UInt64) throws -> UInt16
    func readUInt32(at address: UInt64) throws -> UInt32
    func readUInt64(at address: UInt64) throws -> UInt64
    mutating func writeUInt8(_ value: UInt8, at address: UInt64) throws
    mutating func writeUInt16(_ value: UInt16, at address: UInt64) throws
    mutating func writeUInt32(_ value: UInt32, at address: UInt64) throws
    mutating func writeUInt64(_ value: UInt64, at address: UInt64) throws
    mutating func allocateGuestMemory(size: Int, alignment: Int, attributes: UInt64) throws -> UInt64?
    mutating func freeGuestMemory(address: UInt64, attributes: UInt64) throws -> Bool
}

extension X64MemoryAccess {
    var gsBaseAddress: UInt64? { nil }
    var guestWorkingSetUsedBytes: UInt64 { 0 }

    /// Memory implementations without a guest heap remain non-allocating by default.
    mutating func allocateGuestMemory(size: Int, alignment: Int, attributes: UInt64) throws -> UInt64? { nil }
    mutating func freeGuestMemory(address: UInt64, attributes: UInt64) throws -> Bool { false }
}

typealias X64CodeWindowProvider = (
    _ targetAddress: UInt64,
    _ memory: inout (any X64MemoryAccess)?
) throws -> (bytes: [UInt8], baseAddress: UInt64)

/// Deterministic guest-only values for the small Windows bootstrap API subset.
struct PEGuestBootstrapEnvironment: Sendable {
    let fileTime: UInt64
    let threadID: UInt32
    let processID: UInt32
    let performanceCounter: UInt64
    let commandLineAddress: UInt64
    let argvPointerVariableAddress: UInt64
    let argcVariableAddress: UInt64
    let commodeAddress: UInt64
    let errnoAddress: UInt64
    let onExitArrayAddress: UInt64
    let onExitArrayCapacity: Int

    init(
        fileTime: UInt64,
        threadID: UInt32,
        processID: UInt32,
        performanceCounter: UInt64,
        commandLineAddress: UInt64 = 0x0000_7FFE_1000_0200,
        argvPointerVariableAddress: UInt64 = 0x0000_7FFE_1000_0020,
        argcVariableAddress: UInt64 = 0x0000_7FFE_1000_0030,
        commodeAddress: UInt64 = 0x0000_7FFE_1000_0300,
        errnoAddress: UInt64 = 0x0000_7FFE_1000_0304,
        onExitArrayAddress: UInt64 = 0x0000_7FFE_1000_0400,
        onExitArrayCapacity: Int = 16
    ) {
        self.fileTime = fileTime
        self.threadID = threadID
        self.processID = processID
        self.performanceCounter = performanceCounter
        self.commandLineAddress = commandLineAddress
        self.argvPointerVariableAddress = argvPointerVariableAddress
        self.argcVariableAddress = argcVariableAddress
        self.commodeAddress = commodeAddress
        self.errnoAddress = errnoAddress
        self.onExitArrayAddress = onExitArrayAddress
        self.onExitArrayCapacity = onExitArrayCapacity
    }

    static let testEnvironment = PEGuestBootstrapEnvironment(
        fileTime: 0x01DB_A5E0_0000_0000,
        threadID: 0x1001,
        processID: 0x2001,
        performanceCounter: 0x0000_0000_00F4_2400
    )
}

enum X64ImportDispatchOutcome: Equatable {
    case notHandled
    case handled
    case tailReturn
    /// The guest called ExitProcess. The interpreter stops and reports the exit code
    /// from RCX (the first Win64 argument), which adapters leave unchanged.
    case exitProcess
}

protocol X64ImportDispatch {
    mutating func invoke(
        target: UInt64,
        isCall: Bool,
        returnAddress: UInt64?,
        registers: inout [UInt64],
        memory: inout (any X64MemoryAccess)?
    ) throws -> X64ImportDispatchOutcome
}

enum X64GuestImportStub: CaseIterable, Hashable, Sendable {
    case getSystemTimeAsFileTime
    case getCurrentThreadId
    case getCurrentProcessId
    case setUnhandledExceptionFilter
    case queryPerformanceCounter
    case initializeSListHead
    case xmemAlloc
    case xmemFree
    case xmemGetWorkingSetStatistics
    case xmemIsToolsMemAvailable
    case xmemTransferMemory
    case initializeCriticalSectionAndSpinCount
    case getModuleHandleW
    case getProcAddress
    case createEventW
    case sleepConditionVariableCS
    case wakeAllConditionVariable
    case time64
    case invalidParameterNoInfoNoReturn
    case initterm
    case inittermE
    case registerThreadLocalAtexitCallback
    case getNarrowWinMainCommandLine
    case getPArgv
    case getPArgc
    case setAppType
    case setFmode
    case getPCommode
    case configureNarrowArgv
    case initializeNarrowEnvironment
    case initializeOnExitTable
    case registerOnExitFunction
    case crtAtexit
    case errno
    case getErrno
    case setErrno
    case setUserMathErrorHandler
    case configThreadLocale
    case registerAppStateChangeNotification
    case unregisterAppStateChangeNotification
    case registerAppConstrainedChangeNotification
    case unregisterAppConstrainedChangeNotification
    case getStdHandle
    case writeFile
    case exitProcess
    // Single-threaded kernel32 and msvcrt C runtime adapters (see X64GuestCRuntime below).
    case initializeCriticalSection
    case deleteCriticalSection
    case enterCriticalSection
    case leaveCriticalSection
    case getLastError
    case sleep
    case tlsGetValue
    case getMainArgs
    case iobFunc
    case onExit
    case exitCRT
    case cExit
    case amsgExit
    case abort
    case crtLock
    case crtUnlock
    case malloc
    case calloc
    case free
    case memcpy
    case memmove
    case memset
    case memcmp
    case strlen
    case strcmp
    case strncmp
    case strcpy
    case wcslen
    case signal
    case strerror
    case localeconv
    case lcCodepageFunc
    case mbCurMaxFunc
    case fwrite
    case fputc
    case fputs
    case puts
    case putchar
    case fflush
    case fprintf
    case printf
    case vfprintf
    case vprintf

    var guestAddress: UInt64 {
        switch self {
        case .getSystemTimeAsFileTime: return 0x0000_7FFF_FF00_0100
        case .getCurrentThreadId: return 0x0000_7FFF_FF00_0200
        case .getCurrentProcessId: return 0x0000_7FFF_FF00_0300
        case .setUnhandledExceptionFilter: return 0x0000_7FFF_FF00_0500
        case .queryPerformanceCounter: return 0x0000_7FFF_FF00_0400
        case .initializeSListHead: return 0x0000_7FFF_FF00_2400
        case .xmemAlloc: return 0x0000_7FFF_FF00_2800
        case .xmemFree: return 0x0000_7FFF_FF00_2900
        case .xmemGetWorkingSetStatistics: return 0x0000_7FFF_FF00_2600
        case .xmemIsToolsMemAvailable: return 0x0000_7FFF_FF00_2700
        case .xmemTransferMemory: return 0x0000_7FFF_FF00_2500
        case .initializeCriticalSectionAndSpinCount: return 0x0000_7FFF_FF00_1C00
        case .getModuleHandleW: return 0x0000_7FFF_FF00_1D00
        case .getProcAddress: return 0x0000_7FFF_FF00_1E00
        case .createEventW: return 0x0000_7FFF_FF00_1F00
        case .sleepConditionVariableCS: return 0x0000_7FFF_FF00_2000
        case .wakeAllConditionVariable: return 0x0000_7FFF_FF00_2100
        case .time64: return 0x0000_7FFF_FF00_2200
        case .invalidParameterNoInfoNoReturn: return 0x0000_7FFF_FF00_2300
        case .initterm: return 0x0000_7FFF_FF00_3000
        case .inittermE: return 0x0000_7FFF_FF00_0600
        case .registerThreadLocalAtexitCallback: return 0x0000_7FFF_FF00_0700
        case .getNarrowWinMainCommandLine: return 0x0000_7FFF_FF00_0800
        case .getPArgv: return 0x0000_7FFF_FF00_0900
        case .getPArgc: return 0x0000_7FFF_FF00_0A00
        case .setAppType: return 0x0000_7FFF_FF00_0B00
        case .setFmode: return 0x0000_7FFF_FF00_0C00
        case .getPCommode: return 0x0000_7FFF_FF00_0D00
        case .configureNarrowArgv: return 0x0000_7FFF_FF00_0E00
        case .initializeNarrowEnvironment: return 0x0000_7FFF_FF00_0F00
        case .initializeOnExitTable: return 0x0000_7FFF_FF00_1000
        case .registerOnExitFunction: return 0x0000_7FFF_FF00_1100
        case .crtAtexit: return 0x0000_7FFF_FF00_1200
        case .errno: return 0x0000_7FFF_FF00_1300
        case .getErrno: return 0x0000_7FFF_FF00_1400
        case .setErrno: return 0x0000_7FFF_FF00_1500
        case .setUserMathErrorHandler: return 0x0000_7FFF_FF00_1600
        case .configThreadLocale: return 0x0000_7FFF_FF00_1700
        case .registerAppStateChangeNotification: return 0x0000_7FFF_FF00_1800
        case .unregisterAppStateChangeNotification: return 0x0000_7FFF_FF00_1900
        case .registerAppConstrainedChangeNotification: return 0x0000_7FFF_FF00_1A00
        case .unregisterAppConstrainedChangeNotification: return 0x0000_7FFF_FF00_1B00
        case .getStdHandle: return 0x0000_7FFF_FF00_3100
        case .writeFile: return 0x0000_7FFF_FF00_3200
        case .exitProcess: return 0x0000_7FFF_FF00_3300
        case .initializeCriticalSection: return 0x0000_7FFF_FF00_4000
        case .deleteCriticalSection: return 0x0000_7FFF_FF00_4100
        case .enterCriticalSection: return 0x0000_7FFF_FF00_4200
        case .leaveCriticalSection: return 0x0000_7FFF_FF00_4300
        case .getLastError: return 0x0000_7FFF_FF00_4400
        case .sleep: return 0x0000_7FFF_FF00_4500
        case .tlsGetValue: return 0x0000_7FFF_FF00_4600
        case .getMainArgs: return 0x0000_7FFF_FF00_4700
        case .iobFunc: return 0x0000_7FFF_FF00_4800
        case .onExit: return 0x0000_7FFF_FF00_4900
        case .exitCRT: return 0x0000_7FFF_FF00_4A00
        case .cExit: return 0x0000_7FFF_FF00_4B00
        case .amsgExit: return 0x0000_7FFF_FF00_4C00
        case .abort: return 0x0000_7FFF_FF00_4D00
        case .crtLock: return 0x0000_7FFF_FF00_4E00
        case .crtUnlock: return 0x0000_7FFF_FF00_4F00
        case .malloc: return 0x0000_7FFF_FF00_5000
        case .calloc: return 0x0000_7FFF_FF00_5100
        case .free: return 0x0000_7FFF_FF00_5200
        case .memcpy: return 0x0000_7FFF_FF00_5300
        case .memmove: return 0x0000_7FFF_FF00_5400
        case .memset: return 0x0000_7FFF_FF00_5500
        case .memcmp: return 0x0000_7FFF_FF00_5600
        case .strlen: return 0x0000_7FFF_FF00_5700
        case .strcmp: return 0x0000_7FFF_FF00_5800
        case .strncmp: return 0x0000_7FFF_FF00_5900
        case .strcpy: return 0x0000_7FFF_FF00_5A00
        case .wcslen: return 0x0000_7FFF_FF00_5B00
        case .signal: return 0x0000_7FFF_FF00_5C00
        case .strerror: return 0x0000_7FFF_FF00_5D00
        case .localeconv: return 0x0000_7FFF_FF00_5E00
        case .lcCodepageFunc: return 0x0000_7FFF_FF00_5F00
        case .mbCurMaxFunc: return 0x0000_7FFF_FF00_6000
        case .fwrite: return 0x0000_7FFF_FF00_6100
        case .fputc: return 0x0000_7FFF_FF00_6200
        case .fputs: return 0x0000_7FFF_FF00_6300
        case .puts: return 0x0000_7FFF_FF00_6400
        case .putchar: return 0x0000_7FFF_FF00_6500
        case .fflush: return 0x0000_7FFF_FF00_6600
        case .fprintf: return 0x0000_7FFF_FF00_6700
        case .printf: return 0x0000_7FFF_FF00_6800
        case .vfprintf: return 0x0000_7FFF_FF00_6900
        case .vprintf: return 0x0000_7FFF_FF00_6A00
        }
    }

    static func resolve(module: String, symbol: String) -> Self? {
        switch "\(module.lowercased())!\(symbol)" {
        case "api-ms-win-core-sysinfo-l1-1-0.dll!GetSystemTimeAsFileTime":
            return .getSystemTimeAsFileTime
        case "api-ms-win-core-processthreads-l1-1-0.dll!GetCurrentThreadId":
            return .getCurrentThreadId
        case "api-ms-win-core-processthreads-l1-1-0.dll!GetCurrentProcessId":
            return .getCurrentProcessId
        case "api-ms-win-core-errorhandling-l1-1-0.dll!SetUnhandledExceptionFilter":
            return .setUnhandledExceptionFilter
        case "api-ms-win-core-profile-l1-1-0.dll!QueryPerformanceCounter":
            return .queryPerformanceCounter
        case "api-ms-win-core-interlocked-l1-1-0.dll!InitializeSListHead":
            return .initializeSListHead
        case "xmem.dll!XMemAlloc":
            return .xmemAlloc
        case "xmem.dll!XMemFree":
            return .xmemFree
        case "xmem.dll!XMemGetWorkingSetStatistics":
            return .xmemGetWorkingSetStatistics
        case "xmem.dll!XMemIsToolsMemAvailable":
            return .xmemIsToolsMemAvailable
        case "xmem.dll!XMemTransferMemory":
            return .xmemTransferMemory
        case "api-ms-win-core-synch-l1-1-0.dll!InitializeCriticalSectionAndSpinCount":
            return .initializeCriticalSectionAndSpinCount
        case "api-ms-win-core-libraryloader-l1-2-0.dll!GetModuleHandleW":
            return .getModuleHandleW
        case "api-ms-win-core-libraryloader-l1-2-0.dll!GetProcAddress":
            return .getProcAddress
        case "api-ms-win-core-synch-l1-1-0.dll!CreateEventW":
            return .createEventW
        case "api-ms-win-crt-time-l1-1-0.dll!_time64":
            return .time64
        case "api-ms-win-crt-runtime-l1-1-0.dll!_invalid_parameter_noinfo_noreturn":
            return .invalidParameterNoInfoNoReturn
        case "api-ms-win-crt-runtime-l1-1-0.dll!_initterm":
            return .initterm
        case "api-ms-win-crt-runtime-l1-1-0.dll!_initterm_e":
            return .inittermE
        case "api-ms-win-crt-runtime-l1-1-0.dll!_register_thread_local_exe_atexit_callback":
            return .registerThreadLocalAtexitCallback
        case "api-ms-win-crt-runtime-l1-1-0.dll!_get_narrow_winmain_command_line":
            return .getNarrowWinMainCommandLine
        case "api-ms-win-crt-runtime-l1-1-0.dll!__p___argv":
            return .getPArgv
        case "api-ms-win-crt-runtime-l1-1-0.dll!__p___argc":
            return .getPArgc
        case "api-ms-win-crt-runtime-l1-1-0.dll!_set_app_type":
            return .setAppType
        case "api-ms-win-crt-stdio-l1-1-0.dll!_set_fmode":
            return .setFmode
        case "api-ms-win-crt-stdio-l1-1-0.dll!__p__commode":
            return .getPCommode
        case "api-ms-win-crt-runtime-l1-1-0.dll!_configure_narrow_argv":
            return .configureNarrowArgv
        case "api-ms-win-crt-runtime-l1-1-0.dll!_initialize_narrow_environment":
            return .initializeNarrowEnvironment
        case "api-ms-win-crt-runtime-l1-1-0.dll!_initialize_onexit_table":
            return .initializeOnExitTable
        case "api-ms-win-crt-runtime-l1-1-0.dll!_register_onexit_function":
            return .registerOnExitFunction
        case "api-ms-win-crt-runtime-l1-1-0.dll!_crt_atexit":
            return .crtAtexit
        case "api-ms-win-crt-runtime-l1-1-0.dll!_errno":
            return .errno
        case "api-ms-win-crt-runtime-l1-1-0.dll!_get_errno":
            return .getErrno
        case "api-ms-win-crt-runtime-l1-1-0.dll!_set_errno":
            return .setErrno
        case "api-ms-win-crt-math-l1-1-0.dll!__setusermatherr":
            return .setUserMathErrorHandler
        case "api-ms-win-crt-locale-l1-1-0.dll!_configthreadlocale":
            return .configThreadLocale
        case "api-ms-win-core-psm-appnotify-l1-1-0.dll!RegisterAppStateChangeNotification":
            return .registerAppStateChangeNotification
        case "api-ms-win-core-psm-appnotify-l1-1-0.dll!UnregisterAppStateChangeNotification":
            return .unregisterAppStateChangeNotification
        case "api-ms-win-core-psm-appnotify-l1-1-1.dll!RegisterAppConstrainedChangeNotification":
            return .registerAppConstrainedChangeNotification
        case "api-ms-win-core-psm-appnotify-l1-1-1.dll!UnregisterAppConstrainedChangeNotification":
            return .unregisterAppConstrainedChangeNotification
        case "kernel32.dll!GetStdHandle", "api-ms-win-core-processenvironment-l1-1-0.dll!GetStdHandle":
            return .getStdHandle
        case "kernel32.dll!WriteFile", "api-ms-win-core-file-l1-1-0.dll!WriteFile":
            return .writeFile
        case "kernel32.dll!ExitProcess", "api-ms-win-core-processthreads-l1-1-0.dll!ExitProcess":
            return .exitProcess
        case "kernel32.dll!InitializeCriticalSection":
            return .initializeCriticalSection
        case "kernel32.dll!DeleteCriticalSection":
            return .deleteCriticalSection
        case "kernel32.dll!EnterCriticalSection":
            return .enterCriticalSection
        case "kernel32.dll!LeaveCriticalSection":
            return .leaveCriticalSection
        case "kernel32.dll!GetLastError":
            return .getLastError
        case "kernel32.dll!Sleep":
            return .sleep
        case "kernel32.dll!TlsGetValue":
            return .tlsGetValue
        case "msvcrt.dll!__getmainargs":
            return .getMainArgs
        case "msvcrt.dll!__iob_func":
            return .iobFunc
        case "msvcrt.dll!_onexit":
            return .onExit
        case "msvcrt.dll!exit", "msvcrt.dll!_exit":
            return .exitCRT
        case "msvcrt.dll!_cexit":
            return .cExit
        case "msvcrt.dll!_amsg_exit":
            return .amsgExit
        case "msvcrt.dll!abort":
            return .abort
        case "msvcrt.dll!_lock":
            return .crtLock
        case "msvcrt.dll!_unlock":
            return .crtUnlock
        case "msvcrt.dll!malloc":
            return .malloc
        case "msvcrt.dll!calloc":
            return .calloc
        case "msvcrt.dll!free":
            return .free
        case "msvcrt.dll!memcpy":
            return .memcpy
        case "msvcrt.dll!memmove":
            return .memmove
        case "msvcrt.dll!memset":
            return .memset
        case "msvcrt.dll!memcmp":
            return .memcmp
        case "msvcrt.dll!strlen":
            return .strlen
        case "msvcrt.dll!strcmp":
            return .strcmp
        case "msvcrt.dll!strncmp":
            return .strncmp
        case "msvcrt.dll!strcpy":
            return .strcpy
        case "msvcrt.dll!wcslen":
            return .wcslen
        case "msvcrt.dll!signal":
            return .signal
        case "msvcrt.dll!strerror":
            return .strerror
        case "msvcrt.dll!localeconv":
            return .localeconv
        case "msvcrt.dll!___lc_codepage_func":
            return .lcCodepageFunc
        case "msvcrt.dll!___mb_cur_max_func":
            return .mbCurMaxFunc
        case "msvcrt.dll!fwrite":
            return .fwrite
        case "msvcrt.dll!fputc", "msvcrt.dll!putc":
            return .fputc
        case "msvcrt.dll!fputs":
            return .fputs
        case "msvcrt.dll!puts":
            return .puts
        case "msvcrt.dll!putchar":
            return .putchar
        case "msvcrt.dll!fflush":
            return .fflush
        case "msvcrt.dll!fprintf":
            return .fprintf
        case "msvcrt.dll!printf":
            return .printf
        case "msvcrt.dll!vfprintf":
            return .vfprintf
        case "msvcrt.dll!vprintf":
            return .vprintf
        case "kernel32.dll!SetUnhandledExceptionFilter":
            return .setUnhandledExceptionFilter
        case "kernel32.dll!GetCurrentThreadId":
            return .getCurrentThreadId
        case "kernel32.dll!GetCurrentProcessId":
            return .getCurrentProcessId
        case "kernel32.dll!QueryPerformanceCounter":
            return .queryPerformanceCounter
        case "kernel32.dll!GetSystemTimeAsFileTime":
            return .getSystemTimeAsFileTime
        case "msvcrt.dll!__set_app_type":
            return .setAppType
        case "msvcrt.dll!_initterm":
            return .initterm
        case "msvcrt.dll!__setusermatherr":
            return .setUserMathErrorHandler
        case "msvcrt.dll!_errno":
            return .errno
        default:
            return nil
        }
    }
}

struct X64GuestAppNotification: Equatable {
    let handle: UInt64
    let callback: UInt64
    let context: UInt64
}

struct X64GuestEvent: Equatable {
    let handle: UInt64
    let manualReset: Bool
    var signaled: Bool
}

final class X64GuestImportState {
    var invocationCounts: [X64GuestImportStub: Int] = [:]
    var registeredAppStateNotifications: [X64GuestAppNotification] = []
    var registeredAppConstrainedNotifications: [X64GuestAppNotification] = []
    var nextAppNotificationHandle: UInt64 = 0x0000_7FFF_FF00_8000
    var nextEventHandle: UInt64 = 0x0000_7FFF_FF00_A000
    let synchronizationModuleHandle: UInt64 = 0x0000_7FFF_FF10_0000
    let mainModuleHandle: UInt64 = 0x0000_7FFF_FF10_1000
    var events: [UInt64: X64GuestEvent] = [:]
    var conditionVariableWakeGenerations: [UInt64: UInt64] = [:]
    var lastError: UInt32 = 0
    var unhandledExceptionFilter: UInt64 = 0
    var registeredThreadLocalAtexitCallbacks: [UInt64] = []
    var onExitCallbacks: [UInt64] = []
    var appType: UInt32 = 0
    var fileMode: UInt32 = 0
    var argvMode: UInt32 = 0
    var errnoValue: Int32 = 0
    var userMathErrorHandler: UInt64 = 0
    var threadLocaleMode: Int32 = 0
    var narrowEnvironmentInitialized = false
    var nestedGuestInstructions = 0
    var nestedGuestCallDepth = 0
    var nestedGuestCallCount = 0
    /// Bytes the guest wrote to its standard output and standard error handles, capped.
    var consoleOutput: [UInt8] = []
    var consoleOutputTruncated = false
    var exitCode: UInt32?
    static let maximumConsoleOutputBytes = 1_048_576
    static let standardInputHandle: UInt64 = 0x0000_7FFF_FF20_0010
    static let standardOutputHandle: UInt64 = 0x0000_7FFF_FF20_0020
    static let standardErrorHandle: UInt64 = 0x0000_7FFF_FF20_0030
    static let invalidHandleValue: UInt64 = UInt64.max
}

struct X64GuestImportDispatcher: X64ImportDispatch {
    private(set) var registered: [UInt64: X64GuestImportStub] = [:]
    /// Guest trap addresses written into IAT slots for imports without an adapter,
    /// so a call reports the exact missing module!symbol instead of a bad branch.
    private(set) var missingImports: [UInt64: String] = [:]
    static let missingImportTrapBase: UInt64 = 0x0000_7FFF_FE00_0000
    let environment: PEGuestBootstrapEnvironment
    let state: X64GuestImportState
    var registeredThreadLocalAtexitCallbacks: [UInt64] { state.registeredThreadLocalAtexitCallbacks }
    private var codeWindow: [UInt8]?
    private var codeBaseAddress: UInt64?
    private var codeWindowProvider: X64CodeWindowProvider?
    private var nestedExecutionDepth = 0
    static let maximumInitializerEntries = 4_096
    static let maximumInitializerInstructions = 65_536
    static let maximumNestedExecutionDepth = 8
    static let maximumNestedGuestCallDepth = 16
    static let maximumNestedGuestCallCount = 4_096
    static let maximumNestedGuestInstructions = 262_144

    init(
        environment: PEGuestBootstrapEnvironment = .testEnvironment,
        state: X64GuestImportState = X64GuestImportState()
    ) {
        self.environment = environment
        self.state = state
        // These two exports are resolved dynamically by GetProcAddress rather than
        // appearing as direct PE imports, so register their guest thunks up front.
        self.registered = [
            X64GuestImportStub.sleepConditionVariableCS.guestAddress: .sleepConditionVariableCS,
            X64GuestImportStub.wakeAllConditionVariable.guestAddress: .wakeAllConditionVariable
        ]
    }

    mutating func register(_ stub: X64GuestImportStub) {
        registered[stub.guestAddress] = stub
    }

    mutating func registerMissingImport(_ name: String, at trapAddress: UInt64) {
        missingImports[trapAddress] = name
    }

    mutating func configure(
        codeWindow: [UInt8],
        codeBaseAddress: UInt64,
        codeWindowProvider: X64CodeWindowProvider? = nil
    ) {
        self.codeWindow = codeWindow
        self.codeBaseAddress = codeBaseAddress
        self.codeWindowProvider = codeWindowProvider
    }

    mutating func invoke(
        target: UInt64,
        isCall: Bool,
        returnAddress: UInt64?,
        registers: inout [UInt64],
        memory: inout (any X64MemoryAccess)?
    ) throws -> X64ImportDispatchOutcome {
        if let missing = missingImports[target] {
            throw X64Sandbox.SandboxError.missingImport(missing)
        }
        guard let stub = registered[target] else {
            guard isCall, let codeWindowProvider else { return .notHandled }
            guard state.nestedGuestCallDepth < Self.maximumNestedGuestCallDepth,
                  state.nestedGuestCallCount < Self.maximumNestedGuestCallCount else {
                throw X64Sandbox.SandboxError.importDispatchDepthExceeded
            }
            let originalStackPointer = registers[X64Sandbox.Register.rsp.rawValue]
            let (nestedStackPointer, stackUnderflow) = originalStackPointer.subtractingReportingOverflow(8)
            guard !stackUnderflow else { throw X64Sandbox.SandboxError.stackOverflow }
            let fetched = try codeWindowProvider(target, &memory)
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            let (entryOffset, underflow) = target.subtractingReportingOverflow(fetched.baseAddress)
            guard !underflow, entryOffset < UInt64(fetched.bytes.count) else {
                throw X64Sandbox.SandboxError.invalidBranchTarget
            }

            if let returnAddress {
                try guestMemory.writeUInt64(returnAddress, at: nestedStackPointer)
                memory = guestMemory
            }
            state.nestedGuestCallDepth += 1
            state.nestedGuestCallCount += 1
            defer { state.nestedGuestCallDepth -= 1 }
            var nestedDispatcher = self
            nestedDispatcher.codeWindow = fetched.bytes
            nestedDispatcher.codeBaseAddress = fetched.baseAddress
            let result = try X64Sandbox.execute(
                fetched.bytes,
                memory: guestMemory,
                programBaseAddress: fetched.baseAddress,
                entryOffset: Int(entryOffset),
                initialStackPointer: nestedStackPointer,
                importDispatcher: nestedDispatcher,
                initialRegisters: registers
            )
            if result.stoppedByExit, let exitedMemory = result.memory {
                // ExitProcess inside a nested guest call ends the whole guest process.
                memory = exitedMemory
                for index in registers.indices {
                    registers[index] = result.registers[index]
                }
                state.nestedGuestInstructions += result.instructionsExecuted
                return .exitProcess
            }
            guard result.stoppedByReturn, let updatedMemory = result.memory else {
                throw X64Sandbox.SandboxError.missingReturn
            }
            guard result.registers[X64Sandbox.Register.rsp.rawValue] == nestedStackPointer else {
                throw X64Sandbox.SandboxError.stackOverflow
            }
            memory = updatedMemory
            for index in registers.indices where index != X64Sandbox.Register.rsp.rawValue {
                registers[index] = result.registers[index]
            }
            registers[X64Sandbox.Register.rsp.rawValue] = originalStackPointer
            state.nestedGuestInstructions += result.instructionsExecuted
            guard state.nestedGuestInstructions <= Self.maximumNestedGuestInstructions else {
                throw X64Sandbox.SandboxError.instructionLimit
            }
            return .handled
        }
        state.invocationCounts[stub, default: 0] += 1
        switch stub {
        case .getCurrentThreadId:
            registers[0] = UInt64(environment.threadID)
        case .getCurrentProcessId:
            registers[0] = UInt64(environment.processID)
        case .setUnhandledExceptionFilter:
            let previous = state.unhandledExceptionFilter
            state.unhandledExceptionFilter = registers[1]
            registers[0] = previous
        case .getSystemTimeAsFileTime:
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            try guestMemory.writeUInt64(environment.fileTime, at: registers[1])
            memory = guestMemory
            registers[0] = 0
        case .queryPerformanceCounter:
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            try guestMemory.writeUInt64(environment.performanceCounter, at: registers[1])
            memory = guestMemory
            registers[0] = 1
        case .initializeSListHead:
            // x64 SLIST_HEADER occupies 16 bytes and must be 16-byte aligned.
            // The bounded single-guest-thread model initializes an empty header only;
            // it does not claim lock-free concurrent push/pop semantics.
            let address = registers[1]
            guard address != 0, (address & 0x0F) == 0 else {
                throw X64Sandbox.SandboxError.memoryNotMapped
            }
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            let (secondWordAddress, overflow) = address.addingReportingOverflow(8)
            guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
            try guestMemory.writeUInt64(0, at: address)
            try guestMemory.writeUInt64(0, at: secondWordAddress)
            memory = guestMemory
        case .xmemAlloc:
            // The supplied image has three statically identified XMemAlloc call sites:
            // 0x60000 bytes with attributes 0xF0814000/0, 0x80 bytes with a zero-initialized
            // attribute global, and a third size/attribute pair using the same observed flags.
            // Keep this guest-only allocator bounded; unknown attribute combinations fail closed.
            let requestedSize = registers[1]
            let attributes = registers[2]
            guard requestedSize > 0,
                  requestedSize <= UInt64(X64VirtualMemory.maximumRegionBytes),
                  attributes == 0 || attributes == 0xF081_4000,
                  var guestMemory = memory else {
                registers[0] = 0
                break
            }
            do {
                registers[0] = try guestMemory.allocateGuestMemory(
                    size: Int(requestedSize), alignment: 16, attributes: attributes
                ) ?? 0
                memory = guestMemory
            } catch {
                registers[0] = 0
            }
        case .xmemFree:
            // The two observed free sites pass (pointer, attributes), pairing with
            // the 128-byte and 0x60000-byte XMemAlloc requests. Only those observed
            // attribute values are accepted; unknown pointers are not silently freed.
            let pointer = registers[1]
            let attributes = registers[2]
            guard pointer != 0,
                  attributes == 0 || attributes == 0xF081_4000,
                  var guestMemory = memory else {
                registers[0] = 0
                break
            }
            do {
                _ = try guestMemory.freeGuestMemory(address: pointer, attributes: attributes)
                memory = guestMemory
                registers[0] = 0 // XMemFree is treated as a void-style API.
            } catch {
                registers[0] = 0
            }
        case .xmemIsToolsMemAvailable:
            // Virtualize the observed startup capability check. This does not
            // provide a real Xbox tools-memory partition on the host.
            registers[0] = 1
        case .xmemGetWorkingSetStatistics:
            // The observed startup path requests flag 0x2000000A and uses a
            // 0x78-byte snapshot buffer. Return a deterministic empty snapshot;
            // other flags/arguments remain unsupported.
            let flags = UInt32(truncatingIfNeeded: registers[1])
            let address = registers[2]
            guard address != 0, (address & 0x07) == 0,
                  var guestMemory = memory else {
                registers[0] = 0
                break
            }
            do {
                if flags == 0x2000_0001 {
                    // The observed startup caller reads only the first two qwords and
                    // requires at least 100 MiB of remaining guest budget. Model a
                    // bounded 512 MiB title budget and report the process model's
                    // tracked image/stack/TLS/heap usage; this is not Xbox hardware telemetry.
                    let budget: UInt64 = 512 * 1_024 * 1_024
                    let used = guestMemory.guestWorkingSetUsedBytes
                    guard used <= budget else {
                        registers[0] = 0
                        break
                    }
                    try guestMemory.writeUInt64(budget, at: address)
                    let (usedAddress, overflow) = address.addingReportingOverflow(8)
                    guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
                    try guestMemory.writeUInt64(used, at: usedAddress)
                } else if flags == 0x2000_000A {
                    // The out-of-memory recovery path reads a 0x78-byte snapshot.
                    // Unknown fields remain zero rather than exposing uninitialized guest stack.
                    for wordIndex in 0..<15 {
                        let (wordAddress, overflow) = address.addingReportingOverflow(UInt64(wordIndex * 8))
                        guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
                        try guestMemory.writeUInt64(0, at: wordAddress)
                    }
                } else {
                    registers[0] = 0
                    break
                }
                memory = guestMemory
                registers[0] = 1
            } catch {
                registers[0] = 0
            }
        case .xmemTransferMemory:
            // The supplied call site uses direction 1 and computes size as
            // min(16 MiB, roundUp(delta, 2 MiB)). The guest has no separate
            // Xbox memory partitions, so observed-range requests are no-op success.
            // Unknown directions, sizes, or granularity fail closed.
            let direction = UInt32(truncatingIfNeeded: registers[1])
            let size = registers[2]
            let maximumObservedSize: UInt64 = 0x0100_0000
            let observedGranularity: UInt64 = 0x0020_0000
            let supportedSize = size <= maximumObservedSize &&
                size % observedGranularity == 0
            registers[0] = (direction == 1 && supportedSize) ? 1 : 0
        case .initializeCriticalSectionAndSpinCount:
            let address = registers[1]
            guard address != 0 else {
                state.lastError = 87 // ERROR_INVALID_PARAMETER
                registers[0] = 0
                break
            }
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            func field(_ offset: UInt64) throws -> UInt64 {
                let (value, overflow) = address.addingReportingOverflow(offset)
                guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
                return value
            }
            // x64 CRITICAL_SECTION: DebugInfo, LockCount, RecursionCount,
            // OwningThread, LockSemaphore, SpinCount (40 bytes total).
            try guestMemory.writeUInt64(0, at: field(0))
            try guestMemory.writeUInt32(UInt32.max, at: field(8))
            try guestMemory.writeUInt32(0, at: field(12))
            try guestMemory.writeUInt64(0, at: field(16))
            try guestMemory.writeUInt64(0, at: field(24))
            try guestMemory.writeUInt64(UInt64(UInt32(truncatingIfNeeded: registers[2])), at: field(32))
            memory = guestMemory
            state.lastError = 0
            registers[0] = 1
        case .getModuleHandleW:
            guard let guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            if registers[1] == 0 {
                registers[0] = state.mainModuleHandle
                state.lastError = 0
            } else {
                let moduleName = try readGuestUTF16String(at: registers[1], memory: guestMemory)
                if moduleName.lowercased() == "api-ms-win-core-synch-l1-2-0.dll" {
                    registers[0] = state.synchronizationModuleHandle
                    state.lastError = 0
                } else {
                    registers[0] = 0
                    state.lastError = 126 // ERROR_MOD_NOT_FOUND
                }
            }
        case .getProcAddress:
            guard let guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            let module = registers[1]
            let nameAddress = registers[2]
            if module != state.synchronizationModuleHandle || nameAddress == 0 || (nameAddress >> 16) == 0 {
                registers[0] = 0
                state.lastError = 127 // ERROR_PROC_NOT_FOUND
            } else {
                let symbol = try readGuestCString(at: nameAddress, memory: guestMemory)
                switch symbol {
                case "SleepConditionVariableCS":
                    registers[0] = X64GuestImportStub.sleepConditionVariableCS.guestAddress
                    state.lastError = 0
                case "WakeAllConditionVariable":
                    registers[0] = X64GuestImportStub.wakeAllConditionVariable.guestAddress
                    state.lastError = 0
                default:
                    registers[0] = 0
                    state.lastError = 127 // ERROR_PROC_NOT_FOUND
                }
            }
        case .createEventW:
            if registers[9] != 0 {
                // Named events require a cross-process namespace that this single-process
                // guest model does not implement. Do not fabricate a successful handle.
                registers[0] = 0
                state.lastError = 50 // ERROR_NOT_SUPPORTED
            } else {
                let handle = state.nextEventHandle
                let (nextHandle, overflow) = handle.addingReportingOverflow(0x10)
                guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
                state.events[handle] = X64GuestEvent(
                    handle: handle, manualReset: registers[2] != 0, signaled: registers[8] != 0
                )
                state.nextEventHandle = nextHandle
                state.lastError = 0
                registers[0] = handle
            }
        case .sleepConditionVariableCS:
            guard registers[1] != 0, registers[2] != 0 else {
                registers[0] = 0
                state.lastError = 87 // ERROR_INVALID_PARAMETER
                break
            }
            // The interpreter currently has no guest thread scheduler. It cannot block
            // one guest thread and resume it after a wake, so report a deterministic timeout.
            registers[0] = 0
            state.lastError = UInt32(truncatingIfNeeded: registers[8]) == UInt32.max ? 50 : 1460
        case .wakeAllConditionVariable:
            let conditionVariable = registers[1]
            if conditionVariable == 0 {
                state.lastError = 87 // ERROR_INVALID_PARAMETER
            } else {
                let generation = state.conditionVariableWakeGenerations[conditionVariable, default: 0]
                let (nextGeneration, overflow) = generation.addingReportingOverflow(1)
                guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
                state.conditionVariableWakeGenerations[conditionVariable] = nextGeneration
                state.lastError = 0
            }
            registers[0] = 0
        case .time64:
            let fileTime = Int64(bitPattern: environment.fileTime)
            let (sinceUnixEpoch, overflow) = fileTime.subtractingReportingOverflow(116_444_736_000_000_000)
            guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
            let seconds = sinceUnixEpoch / 10_000_000
            if registers[1] != 0 {
                guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
                try guestMemory.writeUInt64(UInt64(bitPattern: seconds), at: registers[1])
                memory = guestMemory
            }
            registers[0] = UInt64(bitPattern: seconds)
        case .invalidParameterNoInfoNoReturn:
            throw X64Sandbox.SandboxError.guestProcessTerminated(
                "The guest called _invalid_parameter_noinfo_noreturn."
            )
        case .initterm:
            try invokeInitializers(stopOnError: false, returnAddress: returnAddress, registers: &registers, memory: &memory)
        case .inittermE:
            try invokeInitializers(stopOnError: true, returnAddress: returnAddress, registers: &registers, memory: &memory)
        case .registerThreadLocalAtexitCallback:
            state.registeredThreadLocalAtexitCallbacks.append(registers[1])
            registers[0] = 0
        case .getNarrowWinMainCommandLine:
            registers[0] = environment.commandLineAddress
        case .getPArgv:
            registers[0] = environment.argvPointerVariableAddress
        case .getPArgc:
            registers[0] = environment.argcVariableAddress
        case .setAppType:
            state.appType = UInt32(truncatingIfNeeded: registers[1])
            registers[0] = 0
        case .setFmode:
            state.fileMode = UInt32(truncatingIfNeeded: registers[1])
            registers[0] = 0
        case .getPCommode:
            registers[0] = environment.commodeAddress
        case .configureNarrowArgv:
            state.argvMode = UInt32(truncatingIfNeeded: registers[1])
            registers[0] = 0
        case .initializeNarrowEnvironment:
            state.narrowEnvironmentInitialized = true
            registers[0] = 0
        case .initializeOnExitTable:
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            let table = registers[1]
            let first = environment.onExitArrayAddress
            guard environment.onExitArrayCapacity >= 0,
                  environment.onExitArrayCapacity <= 4_096,
                  let capacity = UInt64(exactly: environment.onExitArrayCapacity) else {
                throw X64Sandbox.SandboxError.invalidInitializerRange
            }
            let (capacityBytes, capacityOverflow) = capacity.multipliedReportingOverflow(by: 8)
            let (end, endOverflow) = first.addingReportingOverflow(capacityBytes)
            let (lastField, lastFieldOverflow) = table.addingReportingOverflow(8)
            let (endField, endFieldOverflow) = table.addingReportingOverflow(16)
            guard !capacityOverflow, !endOverflow, !lastFieldOverflow, !endFieldOverflow else {
                throw X64Sandbox.SandboxError.effectiveAddressOverflow
            }
            try guestMemory.writeUInt64(first, at: table)
            try guestMemory.writeUInt64(first, at: lastField)
            try guestMemory.writeUInt64(end, at: endField)
            memory = guestMemory
            registers[0] = 0
        case .registerOnExitFunction:
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            let table = registers[1]
            let function = registers[2]
            let (lastField, lastFieldOverflow) = table.addingReportingOverflow(8)
            let (endField, endFieldOverflow) = table.addingReportingOverflow(16)
            guard !lastFieldOverflow, !endFieldOverflow else {
                throw X64Sandbox.SandboxError.effectiveAddressOverflow
            }
            let first = try guestMemory.readUInt64(at: table)
            let last = try guestMemory.readUInt64(at: lastField)
            let end = try guestMemory.readUInt64(at: endField)
            guard last >= first, last <= end, ((last - first) & 7) == 0 else {
                throw X64Sandbox.SandboxError.invalidInitializerRange
            }
            if last >= end {
                registers[0] = 1
            } else {
                let (nextLast, nextLastOverflow) = last.addingReportingOverflow(8)
                guard !nextLastOverflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
                try guestMemory.writeUInt64(function, at: last)
                try guestMemory.writeUInt64(nextLast, at: lastField)
                state.onExitCallbacks.append(function)
                registers[0] = 0
            }
            memory = guestMemory
        case .crtAtexit:
            state.onExitCallbacks.append(registers[1])
            registers[0] = 0
        case .errno:
            registers[0] = environment.errnoAddress
        case .getErrno:
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            try guestMemory.writeUInt32(UInt32(bitPattern: state.errnoValue), at: registers[1])
            memory = guestMemory
            registers[0] = 0
        case .setErrno:
            state.errnoValue = Int32(bitPattern: UInt32(truncatingIfNeeded: registers[1]))
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            try guestMemory.writeUInt32(UInt32(bitPattern: state.errnoValue), at: environment.errnoAddress)
            memory = guestMemory
            registers[0] = 0
        case .setUserMathErrorHandler:
            state.userMathErrorHandler = registers[1]
            registers[0] = 0
        case .configThreadLocale:
            let previous = state.threadLocaleMode
            state.threadLocaleMode = Int32(bitPattern: UInt32(truncatingIfNeeded: registers[1]))
            registers[0] = UInt64(bitPattern: Int64(previous))
        case .registerAppStateChangeNotification, .registerAppConstrainedChangeNotification:
            let outputAddress = registers[8]
            guard outputAddress != 0 else {
                registers[0] = 0x8000_4003 // E_POINTER
                break
            }
            guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
            let handle = state.nextAppNotificationHandle
            let (nextHandle, overflow) = handle.addingReportingOverflow(0x100)
            guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
            try guestMemory.writeUInt64(handle, at: outputAddress)
            memory = guestMemory
            let notification = X64GuestAppNotification(
                handle: handle,
                callback: registers[1],
                context: registers[2]
            )
            if stub == .registerAppStateChangeNotification {
                state.registeredAppStateNotifications.append(notification)
            } else {
                state.registeredAppConstrainedNotifications.append(notification)
            }
            state.nextAppNotificationHandle = nextHandle
            registers[0] = 0 // S_OK; callbacks are recorded, not invoked by the host.
        case .unregisterAppStateChangeNotification, .unregisterAppConstrainedChangeNotification:
            let handle = registers[1]
            if stub == .unregisterAppStateChangeNotification {
                let count = state.registeredAppStateNotifications.count
                state.registeredAppStateNotifications.removeAll { $0.handle == handle }
                registers[0] = state.registeredAppStateNotifications.count < count ? 0 : 0x8007_0057
            } else {
                let count = state.registeredAppConstrainedNotifications.count
                state.registeredAppConstrainedNotifications.removeAll { $0.handle == handle }
                registers[0] = state.registeredAppConstrainedNotifications.count < count ? 0 : 0x8007_0057
            }
        case .getStdHandle:
            // STD_INPUT_HANDLE (-10), STD_OUTPUT_HANDLE (-11), STD_ERROR_HANDLE (-12).
            switch Int32(truncatingIfNeeded: registers[1]) {
            case -10: registers[0] = X64GuestImportState.standardInputHandle
            case -11: registers[0] = X64GuestImportState.standardOutputHandle
            case -12: registers[0] = X64GuestImportState.standardErrorHandle
            default:
                state.lastError = 6 // ERROR_INVALID_HANDLE
                registers[0] = X64GuestImportState.invalidHandleValue
            }
        case .writeFile:
            // WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped).
            // Only the console pseudo-handles are writable; there is no guest file system yet.
            let handle = registers[1]
            let buffer = registers[2]
            let count = UInt32(truncatingIfNeeded: registers[8])
            let writtenAddress = registers[9]
            guard handle == X64GuestImportState.standardOutputHandle ||
                  handle == X64GuestImportState.standardErrorHandle,
                  var guestMemory = memory else {
                state.lastError = 6 // ERROR_INVALID_HANDLE
                registers[0] = 0
                break
            }
            var index: UInt32 = 0
            while index < count {
                let (address, overflow) = buffer.addingReportingOverflow(UInt64(index))
                guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
                let byte = try guestMemory.readUInt8(at: address)
                if state.consoleOutput.count < X64GuestImportState.maximumConsoleOutputBytes {
                    state.consoleOutput.append(byte)
                } else {
                    state.consoleOutputTruncated = true
                }
                index += 1
            }
            if writtenAddress != 0 {
                try guestMemory.writeUInt32(count, at: writtenAddress)
            }
            memory = guestMemory
            registers[0] = 1
        case .exitProcess:
            state.exitCode = UInt32(truncatingIfNeeded: registers[1])
            return .exitProcess
        case .initializeCriticalSection,
             .deleteCriticalSection,
             .enterCriticalSection,
             .leaveCriticalSection,
             .getLastError,
             .sleep,
             .tlsGetValue,
             .getMainArgs,
             .iobFunc,
             .onExit,
             .exitCRT,
             .cExit,
             .amsgExit,
             .abort,
             .crtLock,
             .crtUnlock,
             .malloc,
             .calloc,
             .free,
             .memcpy,
             .memmove,
             .memset,
             .memcmp,
             .strlen,
             .strcmp,
             .strncmp,
             .strcpy,
             .wcslen,
             .signal,
             .strerror,
             .localeconv,
             .lcCodepageFunc,
             .mbCurMaxFunc,
             .fwrite,
             .fputc,
             .fputs,
             .puts,
             .putchar,
             .fflush,
             .fprintf,
             .printf,
             .vfprintf,
             .vprintf:
            if let outcome = try invokeCRuntime(
                stub, isCall: isCall, registers: &registers, memory: &memory
            ) {
                return outcome
            }
        }
        // An indirect JMP through an import thunk is a tail call. After the
        // adapter runs, the interpreter must return from the current guest frame.
        return isCall ? .handled : .tailReturn
    }

    private func readGuestUTF16String(
        at address: UInt64,
        memory: any X64MemoryAccess,
        maximumCodeUnits: Int = 260
    ) throws -> String {
        guard address != 0 else { throw X64Sandbox.SandboxError.invalidInitializerRange }
        var units: [UInt16] = []
        units.reserveCapacity(min(maximumCodeUnits, 64))
        for index in 0..<maximumCodeUnits {
            let (offset, multiplyOverflow) = UInt64(index).multipliedReportingOverflow(by: 2)
            let (location, addOverflow) = address.addingReportingOverflow(offset)
            guard !multiplyOverflow, !addOverflow else {
                throw X64Sandbox.SandboxError.effectiveAddressOverflow
            }
            let unit = try memory.readUInt16(at: location)
            if unit == 0 { return String(decoding: units, as: UTF16.self) }
            units.append(unit)
        }
        throw X64Sandbox.SandboxError.invalidInitializerRange
    }

    private func readGuestCString(
        at address: UInt64,
        memory: any X64MemoryAccess,
        maximumBytes: Int = 512
    ) throws -> String {
        guard address != 0 else { throw X64Sandbox.SandboxError.invalidInitializerRange }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(min(maximumBytes, 64))
        for index in 0..<maximumBytes {
            let (location, overflow) = address.addingReportingOverflow(UInt64(index))
            guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
            let byte = try memory.readUInt8(at: location)
            if byte == 0 { return String(decoding: bytes, as: UTF8.self) }
            bytes.append(byte)
        }
        throw X64Sandbox.SandboxError.invalidInitializerRange
    }

    private mutating func invokeInitializers(
        stopOnError: Bool,
        returnAddress: UInt64?,
        registers: inout [UInt64],
        memory: inout (any X64MemoryAccess)?
    ) throws {
        guard nestedExecutionDepth < Self.maximumNestedExecutionDepth,
              let codeWindow,
              let codeBaseAddress,
              var guestMemory = memory else {
            throw X64Sandbox.SandboxError.importDispatchDepthExceeded
        }
        let begin = registers[1]
        let end = registers[2]
        guard end >= begin, (begin & 7) == 0, (end & 7) == 0,
              (end - begin) % 8 == 0 else {
            throw X64Sandbox.SandboxError.invalidInitializerRange
        }
        let entryCount = (end - begin) / 8
        guard entryCount <= UInt64(Self.maximumInitializerEntries) else {
            throw X64Sandbox.SandboxError.initializerTableLimitExceeded
        }

        var cursor = begin
        var executedInitializers = 0
        var totalInstructions = 0
        while cursor < end {
            let functionAddress = try guestMemory.readUInt64(at: cursor)
            cursor += 8
            if functionAddress == 0 { continue }
            var callbackCode = codeWindow
            var callbackBase = codeBaseAddress
            var (entryOffset, underflow) = functionAddress.subtractingReportingOverflow(callbackBase)
            if underflow || entryOffset >= UInt64(callbackCode.count) {
                guard let codeWindowProvider else {
                    throw X64Sandbox.SandboxError.invalidBranchTarget
                }
                var guestMemoryOptional: (any X64MemoryAccess)? = guestMemory
                let fetched = try codeWindowProvider(functionAddress, &guestMemoryOptional)
                guard let updatedMemory = guestMemoryOptional else {
                    throw X64Sandbox.SandboxError.memoryNotMapped
                }
                guestMemory = updatedMemory
                callbackCode = fetched.bytes
                callbackBase = fetched.baseAddress
                (entryOffset, underflow) = functionAddress.subtractingReportingOverflow(callbackBase)
                guard !underflow, entryOffset < UInt64(callbackCode.count) else {
                    throw X64Sandbox.SandboxError.invalidBranchTarget
                }
                self.codeWindow = callbackCode
                self.codeBaseAddress = callbackBase
            }
            let (callbackStackPointer, stackUnderflow) = registers[4].subtractingReportingOverflow(8)
            guard !stackUnderflow else { throw X64Sandbox.SandboxError.stackOverflow }
            if let returnAddress {
                try guestMemory.writeUInt64(returnAddress, at: callbackStackPointer)
            }

            var nestedDispatcher = self
            nestedDispatcher.nestedExecutionDepth += 1
            nestedDispatcher.codeWindow = callbackCode
            nestedDispatcher.codeBaseAddress = callbackBase
            let result = try X64Sandbox.execute(
                callbackCode,
                memory: guestMemory,
                programBaseAddress: callbackBase,
                entryOffset: Int(entryOffset),
                initialStackPointer: callbackStackPointer,
                importDispatcher: nestedDispatcher
            )
            if let exitCode = result.exitCode {
                // Initializer tables have no channel to unwind a process exit to the caller yet.
                throw X64Sandbox.SandboxError.guestProcessTerminated(
                    "ExitProcess(\(exitCode)) was called from a CRT initializer"
                )
            }
            guard result.stoppedByReturn, let updatedMemory = result.memory else {
                throw X64Sandbox.SandboxError.missingReturn
            }
            guard result.registers[X64Sandbox.Register.rsp.rawValue] == callbackStackPointer else {
                throw X64Sandbox.SandboxError.stackOverflow
            }
            guestMemory = updatedMemory
            executedInitializers += 1
            totalInstructions += result.instructionsExecuted
            guard executedInitializers <= Self.maximumInitializerEntries,
                  totalInstructions <= Self.maximumInitializerInstructions else {
                throw X64Sandbox.SandboxError.initializerTableLimitExceeded
            }
            if stopOnError && result[.rax] != 0 {
                registers[0] = result[.rax]
                memory = guestMemory
                return
            }
        }
        registers[0] = 0
        memory = guestMemory
    }
}

struct X64Sandbox {
    enum Register: Int, CaseIterable {
        case rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi
        case r8, r9, r10, r11, r12, r13, r14, r15

        var name: String {
            ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
             "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"][rawValue]
        }
    }

    struct Flags {
        var carry = false
        var zero = false
        var sign = false
        var overflow = false
        var parity = false
    }

    struct Result {
        let registers: [UInt64]
        let instructionsExecuted: Int
        let stoppedByReturn: Bool
        let flags: Flags
        let memory: (any X64MemoryAccess)?
        /// Set when the guest stopped by calling ExitProcess rather than returning.
        var exitCode: UInt32? = nil
        var stoppedByExit: Bool { exitCode != nil }
        var zeroFlag: Bool { flags.zero }
        subscript(_ register: Register) -> UInt64 { registers[register.rawValue] }
    }

    enum SandboxError: LocalizedError {
        case emptyProgram, programTooLarge, instructionLimit, truncatedInstruction
        case unsupportedInstruction(String), unsupportedAddressingMode, missingReturn, callStackOverflow
        case invalidBranchTarget, invalidEntryOffset, stackUnderflow, stackOverflow, memoryNotMapped, effectiveAddressOverflow
        case invalidInitializerRange, initializerTableLimitExceeded, importDispatchDepthExceeded, invalidInitialRegisterCount
        case guestProcessTerminated(String)
        case missingImport(String)

        var errorDescription: String? {
            switch self {
            case .emptyProgram: return "The synthetic program is empty."
            case .programTooLarge: return "The synthetic program exceeds the configured code-window byte limit."
            case .instructionLimit: return "Execution stopped at the instruction safety limit."
            case .truncatedInstruction: return "The program ends in the middle of an instruction."
            case .unsupportedInstruction(let detail): return "Unsupported x86-64 instruction: \(detail)"
            case .unsupportedAddressingMode: return "This x86-64 addressing form is not implemented."
            case .missingReturn: return "The program did not reach a RET instruction."
            case .callStackOverflow: return "The synthetic call stack reached its safety limit."
            case .invalidBranchTarget: return "A branch target is outside the synthetic program."
            case .invalidEntryOffset: return "The initial instruction offset is outside the supplied code window."
            case .stackUnderflow: return "The synthetic stack is empty."
            case .stackOverflow: return "The synthetic stack reached its safety limit."
            case .memoryNotMapped: return "This instruction requires a mapped synthetic memory region."
            case .effectiveAddressOverflow: return "The calculated synthetic memory address overflowed."
            case .invalidInitializerRange: return "The CRT initializer table range is malformed."
            case .initializerTableLimitExceeded: return "The CRT initializer table exceeded the bounded execution budget."
            case .importDispatchDepthExceeded: return "Nested guest import dispatch exceeded its safety depth."
            case .invalidInitialRegisterCount: return "The initial guest register file must contain exactly sixteen values."
            case .guestProcessTerminated(let reason): return "Guest process terminated: \(reason)"
            case .missingImport(let name): return "The guest called \(name), which the engine does not provide yet."
            }
        }
    }

    static let maximumProgramBytes = 16_777_216
    static let maximumInstructions = 65_536
    static let maximumStackEntries = 256
    static let maximumCallDepth = 64

    /// A deliberately limited x86-64 subset for synthetic byte sequences:
    /// width-specific MOV (including imm8 byte registers), MOVSX/MOVZX/MOVSXD, LEA, XCHG, arithmetic/logical,
    /// signed IMUL, INC/DEC, shifts, parity-aware short/near branches, SETcc/CMOVcc, relative and bounded
    /// indirect CALL/JMP, PUSH/POP/LEAVE, single-byte NOP, and bounded multi-byte NOP (0F 1F /0).
    /// Memory operations use a caller-supplied bounded region with base/SIB,
    /// displacement, and RIP-relative addressing. Unsupported encodings fail closed.
    /// This is not a PE loader, JIT, ABI, operating-system, or Xbox runtime.
    static func execute(
        _ bytes: [UInt8],
        memory: (any X64MemoryAccess)? = nil,
        programBaseAddress: UInt64 = 0x4_0000,
        entryOffset: Int = 0,
        initialStackPointer: UInt64? = nil,
        importDispatcher: (any X64ImportDispatch)? = nil,
        initialRegisters: [UInt64]? = nil
    ) throws -> Result {
        guard !bytes.isEmpty else { throw SandboxError.emptyProgram }
        guard bytes.count <= maximumProgramBytes else { throw SandboxError.programTooLarge }
        guard entryOffset >= 0 && entryOffset < bytes.count else { throw SandboxError.invalidEntryOffset }
        if let initialRegisters, initialRegisters.count != 16 {
            throw SandboxError.invalidInitialRegisterCount
        }

        var registers = initialRegisters ?? Array(repeating: UInt64.zero, count: 16)
        var stack: [UInt64] = []
        var callStack: [Int] = []
        // The bounded AVX subset tracks only vector registers proven to be all-zero.
        var ymmRegisters = Array(repeating: [UInt8](repeating: 0, count: 32), count: 16)
        var initializedVectorRegisters = Set<Int>()
        var ip = entryOffset
        var executed = 0
        var flags = Flags()
        var memoryState = memory
        let guestGSBase = memoryState?.gsBaseAddress ?? 0
        var importDispatcherState = importDispatcher
        let usesGuestStack = initialStackPointer != nil
        if let initialStackPointer {
            guard memoryState != nil else { throw SandboxError.memoryNotMapped }
            registers[Register.rsp.rawValue] = initialStackPointer
        }

        func updateStackPointer() {
            registers[Register.rsp.rawValue] = UInt64(maximumStackEntries - stack.count) * 8
        }

        func pushStackValue(_ value: UInt64) throws {
            if usesGuestStack {
                guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                let (next, underflow) = registers[Register.rsp.rawValue].subtractingReportingOverflow(8)
                guard !underflow else { throw SandboxError.stackOverflow }
                try mapped.writeUInt64(value, at: next)
                memoryState = mapped
                registers[Register.rsp.rawValue] = next
            } else {
                guard stack.count < Self.maximumStackEntries else { throw SandboxError.stackOverflow }
                stack.append(value)
                updateStackPointer()
            }
        }

        func popStackValue() throws -> UInt64 {
            if usesGuestStack {
                guard let mapped = memoryState else { throw SandboxError.memoryNotMapped }
                let current = registers[Register.rsp.rawValue]
                let value = try mapped.readUInt64(at: current)
                let (next, overflow) = current.addingReportingOverflow(8)
                guard !overflow else { throw SandboxError.stackUnderflow }
                registers[Register.rsp.rawValue] = next
                memoryState = mapped
                return value
            }
            guard let value = stack.popLast() else { throw SandboxError.stackUnderflow }
            updateStackPointer()
            return value
        }

        while ip < bytes.count {
            guard executed < maximumInstructions else { throw SandboxError.instructionLimit }
            let start = ip
            var operand16 = false
            var useGS = false
            var rex: UInt8 = 0
            var prefixCount = 0
            while ip < bytes.count {
                let prefix = bytes[ip]
                if prefix == 0x66 {
                    operand16 = true
                } else if prefix == 0x65 {
                    useGS = true
                } else if prefix == 0x64 {
                    throw SandboxError.unsupportedInstruction("FS segment override")
                } else if prefix == 0xF0 {
                    // LOCK: the interpreter runs one guest thread and completes each
                    // read-modify-write before the next instruction, so it is already atomic.
                    rex = 0
                } else if prefix >= 0x40 && prefix <= 0x4F {
                    rex = prefix
                } else {
                    break
                }
                ip += 1
                prefixCount += 1
                guard prefixCount <= 8 else { throw SandboxError.unsupportedInstruction("excessive instruction prefixes") }
            }
            guard ip < bytes.count else { throw SandboxError.truncatedInstruction }
            let segmentBase = useGS ? guestGSBase : 0

            let opcode = bytes[ip]
            ip += 1

            // Bounded VEX2 subset for the supplied startup path: zeroing VXORPS,
            // VZEROUPPER, and 256-bit VMOVUPS stores from a proven-zero YMM register.
            if opcode == 0xC5 {
                guard rex == 0, !operand16, !useGS else {
                    throw SandboxError.unsupportedInstruction("legacy prefix before VEX2")
                }
                let vex = try readByte(bytes, at: &ip)
                let vexOpcode = try readByte(bytes, at: &ip)
                let vexR = (vex & 0x80) == 0 ? 8 : 0
                let vexV = Int((~(vex >> 3)) & 0x0F)
                let vexL = (vex & 0x04) != 0
                let vexPP = vex & 0x03

                if vexOpcode == 0x77 {
                    guard vexR == 0, vexV == 0, !vexL, vexPP == 0 else {
                        throw SandboxError.unsupportedInstruction("VEX2 VZEROUPPER variant")
                    }
                    for register in ymmRegisters.indices where initializedVectorRegisters.contains(register) {
                        ymmRegisters[register].replaceSubrange(16..<32, with: repeatElement(UInt8.zero, count: 16))
                    }
                    executed += 1
                    continue
                }

                if vexOpcode == 0x57 {
                    let modRM = try readByte(bytes, at: &ip)
                    let mode = modRM >> 6
                    let destination = Int((modRM >> 3) & 7) + vexR
                    let source2 = Int(modRM & 7)
                    guard vexPP == 0, mode == 0b11,
                          destination == vexV, destination == source2 else {
                        throw SandboxError.unsupportedInstruction("VEX2 VXORPS outside zero-self form")
                    }
                    ymmRegisters[destination] = Array(repeating: 0, count: 32)
                    initializedVectorRegisters.insert(destination)
                    executed += 1
                    continue
                }

                if vexOpcode == 0x10 {
                    let modRM = try readByte(bytes, at: &ip)
                    let mode = modRM >> 6
                    let destination = Int((modRM >> 3) & 7) + vexR
                    let rmLow = Int(modRM & 7)
                    guard vexL, vexPP == 0, vexV == 0, mode != 0b11 else {
                        throw SandboxError.unsupportedInstruction("VEX2 VMOVUPS load requires a 256-bit memory source")
                    }
                    let address = try effectiveAddress(
                        bytes: bytes, ip: &ip, mod: mode, rmLow: rmLow, rex: 0,
                        registers: registers, programBaseAddress: programBaseAddress,
                        segmentBase: segmentBase
                    )
                    guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                    var vector = [UInt8](repeating: 0, count: 32)
                    for wordIndex in 0..<4 {
                        let (wordAddress, overflow) = address.addingReportingOverflow(UInt64(wordIndex * 8))
                        guard !overflow else { throw SandboxError.effectiveAddressOverflow }
                        let word = try mapped.readUInt64(at: wordAddress)
                        for byteIndex in 0..<8 {
                            vector[wordIndex * 8 + byteIndex] = UInt8(truncatingIfNeeded: word >> (byteIndex * 8))
                        }
                    }
                    ymmRegisters[destination] = vector
                    initializedVectorRegisters.insert(destination)
                    executed += 1
                    continue
                }

                if vexOpcode == 0x11 {
                    let modRM = try readByte(bytes, at: &ip)
                    let mode = modRM >> 6
                    let source = Int((modRM >> 3) & 7) + vexR
                    let rmLow = Int(modRM & 7)
                    guard vexL, vexPP == 0, vexV == 0, mode != 0b11,
                          initializedVectorRegisters.contains(source) else {
                        throw SandboxError.unsupportedInstruction("VEX2 VMOVUPS store requires an initialized YMM source")
                    }
                    let address = try effectiveAddress(
                        bytes: bytes, ip: &ip, mod: mode, rmLow: rmLow, rex: 0,
                        registers: registers, programBaseAddress: programBaseAddress,
                        segmentBase: segmentBase
                    )
                    guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                    for wordIndex in 0..<4 {
                        let (wordAddress, overflow) = address.addingReportingOverflow(UInt64(wordIndex * 8))
                        guard !overflow else { throw SandboxError.effectiveAddressOverflow }
                        let word = (0..<8).reduce(UInt64.zero) { partial, byteIndex in
                            partial | (UInt64(ymmRegisters[source][wordIndex * 8 + byteIndex]) << (byteIndex * 8))
                        }
                        try mapped.writeUInt64(word, at: wordAddress)
                    }
                    memoryState = mapped
                    executed += 1
                    continue
                }

                throw SandboxError.unsupportedInstruction(String(format: "VEX2 opcode %02X", vexOpcode))
            }

            // Do not silently execute 16-bit forms using 32-bit semantics.
            // Only the explicitly implemented MOV forms accept operand-size override.
            let supportsOperand16 = [UInt8(0x88),0x89,0x8A,0x8B,0x98,0x99,0xC6,0xC7,0x90,0x0F,0x81,0x83,0x05,0x0D,0x25,0x2D,0x35,0x3D,0xA9].contains(opcode) || (opcode >= 0xB8 && opcode <= 0xBF)
            guard !operand16 || supportsOperand16 else {
                throw SandboxError.unsupportedInstruction("16-bit operand-size override for opcode 0x\(String(format: "%02X", opcode))")
            }

            // Sign-extension accumulator helpers: CBW/CWDE/CDQE and CWD/CDQ/CQO.
            // These instructions do not modify arithmetic flags.
            if opcode == 0x98 {
                if operand16 && (rex & 0x08) == 0 {
                    let source = UInt8(truncatingIfNeeded: registers[Register.rax.rawValue])
                    let value = Int16(Int8(bitPattern: source))
                    registers[Register.rax.rawValue] =
                        (registers[Register.rax.rawValue] & ~UInt64(0xFFFF)) |
                        UInt64(UInt16(bitPattern: value))
                } else if (rex & 0x08) != 0 {
                    let source = UInt32(truncatingIfNeeded: registers[Register.rax.rawValue])
                    let value = Int64(Int32(bitPattern: source))
                    registers[Register.rax.rawValue] = UInt64(bitPattern: value)
                } else {
                    let source = UInt16(truncatingIfNeeded: registers[Register.rax.rawValue])
                    let value = Int32(Int16(bitPattern: source))
                    registers[Register.rax.rawValue] = UInt64(UInt32(bitPattern: value))
                }
                executed += 1
                continue
            }
            if opcode == 0x99 {
                if operand16 && (rex & 0x08) == 0 {
                    let source = UInt16(truncatingIfNeeded: registers[Register.rax.rawValue])
                    let value: UInt16 = (source & 0x8000) == 0 ? 0 : 0xFFFF
                    registers[Register.rdx.rawValue] =
                        (registers[Register.rdx.rawValue] & ~UInt64(0xFFFF)) | UInt64(value)
                } else if (rex & 0x08) != 0 {
                    registers[Register.rdx.rawValue] =
                        (registers[Register.rax.rawValue] & (1 << 63)) == 0 ? 0 : UInt64.max
                } else {
                    let source = UInt32(truncatingIfNeeded: registers[Register.rax.rawValue])
                    registers[Register.rdx.rawValue] = (source & 0x8000_0000) == 0 ? 0 : 0xFFFF_FFFF
                }
                executed += 1
                continue
            }

            if opcode == 0x90 && (rex == 0 || (rex & 0x01) == 0) {
                executed += 1
                continue
            }
            // LEAVE restores RSP from RBP, discards the active frame, then pops saved RBP.
            if opcode == 0xC9 && rex == 0 {
                let framePointer = registers[Register.rbp.rawValue]
                if usesGuestStack {
                    registers[Register.rsp.rawValue] = framePointer
                } else {
                    guard framePointer % 8 == 0,
                          framePointer <= UInt64(Self.maximumStackEntries * 8) else {
                        throw SandboxError.stackUnderflow
                    }
                    let frameDepth = Self.maximumStackEntries - Int(framePointer / 8)
                    guard frameDepth > 0, frameDepth <= stack.count else {
                        throw SandboxError.stackUnderflow
                    }
                    if stack.count > frameDepth {
                        stack.removeLast(stack.count - frameDepth)
                    }
                    registers[Register.rsp.rawValue] = framePointer
                }
                registers[Register.rbp.rawValue] = try popStackValue()
                executed += 1
                continue
            }

            if opcode == 0xC3 && rex == 0 {
                executed += 1
                if let returnAddress = callStack.popLast() {
                    if usesGuestStack {
                        let storedReturn = try popStackValue()
                        let (expectedReturn, overflow) = programBaseAddress.addingReportingOverflow(UInt64(returnAddress))
                        guard !overflow, storedReturn == expectedReturn else { throw SandboxError.invalidBranchTarget }
                    }
                    ip = returnAddress
                    continue
                }
                return Result(registers: registers, instructionsExecuted: executed,
                              stoppedByReturn: true, flags: flags, memory: memoryState)
            }

            // CALL rel32: local calls use the current window; distant guest functions
            // are dispatched through a bounded on-demand PE code window.
            if opcode == 0xE8 && rex == 0 {
                let rawDisplacement = try readUInt32(bytes, at: &ip)
                let displacement = Int64(Int32(bitPattern: rawDisplacement))
                let targetOffset = Int64(ip) + displacement
                if targetOffset >= 0 && targetOffset < Int64(bytes.count) {
                    guard callStack.count < maximumCallDepth else { throw SandboxError.callStackOverflow }
                    let (returnAddress, overflow) = programBaseAddress.addingReportingOverflow(UInt64(ip))
                    guard !overflow else { throw SandboxError.invalidBranchTarget }
                    if usesGuestStack { try pushStackValue(returnAddress) }
                    callStack.append(ip)
                    ip = Int(targetOffset)
                } else {
                    let (nextAddress, baseOverflow) = programBaseAddress.addingReportingOverflow(UInt64(ip))
                    guard !baseOverflow else { throw SandboxError.invalidBranchTarget }
                    let targetAddress: UInt64
                    if displacement >= 0 {
                        let (value, overflow) = nextAddress.addingReportingOverflow(UInt64(displacement))
                        guard !overflow else { throw SandboxError.invalidBranchTarget }
                        targetAddress = value
                    } else {
                        let (value, underflow) = nextAddress.subtractingReportingOverflow(UInt64(-displacement))
                        guard !underflow else { throw SandboxError.invalidBranchTarget }
                        targetAddress = value
                    }
                    guard var dispatcher = importDispatcherState else {
                        throw SandboxError.invalidBranchTarget
                    }
                    let outcome = try dispatcher.invoke(
                        target: targetAddress,
                        isCall: true,
                        returnAddress: nextAddress,
                        registers: &registers,
                        memory: &memoryState
                    )
                    if outcome == .exitProcess {
                        return Result(registers: registers, instructionsExecuted: executed + 1,
                                      stoppedByReturn: false, flags: flags, memory: memoryState,
                                      exitCode: UInt32(truncatingIfNeeded: registers[Register.rcx.rawValue]))
                    }
                    guard outcome == .handled else {
                        throw SandboxError.invalidBranchTarget
                    }
                    importDispatcherState = dispatcher
                }
                executed += 1
                continue
            }

            // Accumulator XCHG short forms (90+rd); 90 without REX.B is NOP.
            if opcode >= 0x90 && opcode <= 0x97 && (opcode != 0x90 || (rex & 0x01) != 0) {
                let other = Int(opcode - 0x90) + ((rex & 0x01) == 0 ? 0 : 8)
                let accumulator = Register.rax.rawValue
                if (rex & 0x08) != 0 {
                    let temporary = registers[accumulator]
                    registers[accumulator] = registers[other]
                    registers[other] = temporary
                } else if operand16 {
                    let a = registers[accumulator]
                    let b = registers[other]
                    registers[accumulator] = (a & ~UInt64(0xFFFF)) | (b & 0xFFFF)
                    registers[other] = (b & ~UInt64(0xFFFF)) | (a & 0xFFFF)
                } else {
                    let a = UInt32(truncatingIfNeeded: registers[accumulator])
                    let b = UInt32(truncatingIfNeeded: registers[other])
                    registers[accumulator] = UInt64(b)
                    registers[other] = UInt64(a)
                }
                executed += 1
                continue
            }

            // PUSH sign-extended immediate (imm8 or imm32).
            if (opcode == 0x6A || opcode == 0x68) && rex == 0 {
                let value: UInt64
                if opcode == 0x6A {
                    value = UInt64(bitPattern: Int64(Int8(bitPattern: try readByte(bytes, at: &ip))))
                } else {
                    let raw = try readUInt32(bytes, at: &ip)
                    value = UInt64(bitPattern: Int64(Int32(bitPattern: raw)))
                }
                try pushStackValue(value)
                executed += 1
                continue
            }

            // PUSH/POP register (including R8-R15 via REX.B).
            if opcode >= 0x50 && opcode <= 0x5F && (rex == 0 || (rex & 0xF0) == 0x40) {
                let index = Int(opcode & 0x07) + ((rex & 0x01) == 0 ? 0 : 8)
                if opcode <= 0x57 {
                    try pushStackValue(registers[index])
                } else {
                    registers[index] = try popStackValue()
                }
                executed += 1
                continue
            }
            // MOV r16/r32/r64, immediate with architectural zero-extension/partial-write rules.
            if opcode >= 0xB8 && opcode <= 0xBF {
                let index = Int(opcode - 0xB8) + ((rex & 0x01) == 0 ? 0 : 8)
                if (rex & 0x08) != 0 {
                    registers[index] = try readUInt64(bytes, at: &ip)
                } else if operand16 {
                    let immediate = try readUInt16(bytes, at: &ip)
                    registers[index] = (registers[index] & ~UInt64(0xFFFF)) | UInt64(immediate)
                } else {
                    registers[index] = UInt64(try readUInt32(bytes, at: &ip))
                }
                executed += 1
                continue
            }

            // MOV r8, imm8 (B0-B7), including legacy high-byte registers and REX.B extensions.
            if opcode >= 0xB0 && opcode <= 0xB7 {
                let index = Int(opcode - 0xB0) + ((rex & 0x01) == 0 ? 0 : 8)
                let immediate = try readByte(bytes, at: &ip)
                setByteRegisterValue(immediate, index: index, hasREX: rex != 0, registers: &registers)
                executed += 1
                continue
            }

            // Relative JMP and short Jcc. Displacements are relative to the next instruction.
            if opcode == 0xEB && rex == 0 {
                let displacement = Int(Int8(bitPattern: try readByte(bytes, at: &ip)))
                try branch(to: Int64(ip) + Int64(displacement), bytesCount: bytes.count, ip: &ip)
                executed += 1
                continue
            }
            if opcode == 0xE9 && rex == 0 {
                let displacement = Int32(bitPattern: try readUInt32(bytes, at: &ip))
                try branch(to: Int64(ip) + Int64(displacement), bytesCount: bytes.count, ip: &ip)
                executed += 1
                continue
            }
            if opcode >= 0x72 && opcode <= 0x7F && rex == 0 {
                let displacement = Int(Int8(bitPattern: try readByte(bytes, at: &ip)))
                guard let take = condition(for: opcode & 0x0F, flags: flags) else {
                    throw SandboxError.unsupportedInstruction(String(format: "short Jcc 0x%02X", opcode))
                }
                if take {
                    try branch(to: Int64(ip) + Int64(displacement), bytesCount: bytes.count, ip: &ip)
                }
                executed += 1
                continue
            }
            // 0F-prefixed instructions: MOVZX from mapped memory or near Jcc rel32.
            if opcode == 0x0F {
                let second = try readByte(bytes, at: &ip)
                // CMPXCHG consumes the 0x66 override; multi-byte NOP ignores operand size.
                guard !operand16 || second == 0xB0 || second == 0xB1 || second == 0x1F else {
                    throw SandboxError.unsupportedInstruction(
                        "16-bit operand-size override for 0F opcode 0x\(String(format: "%02X", second))"
                    )
                }
                // Multi-byte NOP (0F 1F /0). Decode and validate its ModRM/SIB/displacement
                // so instruction alignment is preserved, but never read or write the operand.
                if second == 0x1F {
                    let modRM = try readByte(bytes, at: &ip)
                    guard ((modRM >> 3) & 7) == 0 else {
                        throw SandboxError.unsupportedInstruction("multi-byte NOP ModRM extension")
                    }
                    let mode = modRM >> 6
                    if mode != 0b11 {
                        let rmLow = Int(modRM & 7)
                        _ = try effectiveAddress(
                            bytes: bytes, ip: &ip, mod: mode, rmLow: rmLow, rex: rex,
                            registers: registers, programBaseAddress: programBaseAddress,
                            segmentBase: segmentBase
                        )
                    }
                    executed += 1
                    continue
                }
                if second == 0xA2 { // CPUID
                    let values = cpuid(
                        leaf: UInt32(truncatingIfNeeded: registers[Register.rax.rawValue]),
                        subleaf: UInt32(truncatingIfNeeded: registers[Register.rcx.rawValue])
                    )
                    registers[Register.rax.rawValue] = UInt64(values.eax)
                    registers[Register.rbx.rawValue] = UInt64(values.ebx)
                    registers[Register.rcx.rawValue] = UInt64(values.ecx)
                    registers[Register.rdx.rawValue] = UInt64(values.edx)
                    executed += 1
                    continue
                }

                if second == 0x31 { // RDTSC: deterministic guest counter, not host CPU state.
                    let timestamp = UInt64(executed + 1) * 10_000 + 1_000_000
                    registers[Register.rax.rawValue] = UInt64(UInt32(truncatingIfNeeded: timestamp))
                    registers[Register.rdx.rawValue] = UInt64(UInt32(truncatingIfNeeded: timestamp >> 32))
                    executed += 1
                    continue
                }

                // BT r/m64, r64; register operands only for this startup CPU-feature probe.
                if second == 0xA3 {
                    let modRM = try readByte(bytes, at: &ip)
                    guard (modRM >> 6) == 0b11 else { throw SandboxError.unsupportedAddressingMode }
                    let sourceIndex = Int((modRM >> 3) & 7) + ((rex & 0x04) == 0 ? 0 : 8)
                    let targetIndex = Int(modRM & 7) + ((rex & 0x01) == 0 ? 0 : 8)
                    let width = (rex & 0x08) != 0 ? 64 : 32
                    let bitIndex = Int(registers[sourceIndex] & UInt64(width - 1))
                    let target = registers[targetIndex]
                    flags.carry = ((target >> bitIndex) & 1) != 0
                    executed += 1
                    continue
                }

                // BT r/m32/64, imm8 (/4); register operands only.
                if second == 0xBA {
                    let modRM = try readByte(bytes, at: &ip)
                    guard ((modRM >> 3) & 7) == 4, (modRM >> 6) == 0b11 else {
                        throw SandboxError.unsupportedAddressingMode
                    }
                    let targetIndex = Int(modRM & 7) + ((rex & 0x01) == 0 ? 0 : 8)
                    let width = (rex & 0x08) != 0 ? 64 : 32
                    let bitIndex = Int(try readByte(bytes, at: &ip)) & (width - 1)
                    flags.carry = ((registers[targetIndex] >> bitIndex) & 1) != 0
                    executed += 1
                    continue
                }

                // BSWAP r32/r64. The 32-bit form zero-extends into the full register.
                if second >= 0xC8 && second <= 0xCF {
                    let registerIndex = Int(second & 0x07) + ((rex & 0x01) == 0 ? 0 : 8)
                    if (rex & 0x08) != 0 {
                        registers[registerIndex] = registers[registerIndex].byteSwapped
                    } else {
                        registers[registerIndex] = UInt64(UInt32(truncatingIfNeeded: registers[registerIndex]).byteSwapped)
                    }
                    executed += 1
                    continue
                }

                // CMOVcc r16/32/64, r/m16/32/64 (selected conditions).
                if second >= 0x40 && second <= 0x4F {
                    guard !operand16 else { throw SandboxError.unsupportedAddressingMode }
                    let modRM = try readByte(bytes, at: &ip)
                    let mode = modRM >> 6
                    let destination = Int((modRM >> 3) & 7) + ((rex & 0x04) == 0 ? 0 : 8)
                    let rmLow = Int(modRM & 7)
                    guard let take = condition(for: second & 0x0F, flags: flags) else {
                        throw SandboxError.unsupportedInstruction(String(format: "CMOVcc 0F %02X", second))
                    }
                    let source: UInt64
                    if mode == 0b11 {
                        let sourceRegister = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                        source = registers[sourceRegister]
                    } else {
                        guard let mapped = memoryState else { throw SandboxError.memoryNotMapped }
                        let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                           rmLow: rmLow, rex: rex, registers: registers,
                                                           programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                        source = (rex & 0x08) != 0
                            ? try mapped.readUInt64(at: address)
                            : UInt64(try mapped.readUInt32(at: address))
                    }
                    if take {
                        registers[destination] = (rex & 0x08) != 0
                            ? source
                            : UInt64(UInt32(truncatingIfNeeded: source))
                    }
                    executed += 1
                    continue
                }

                // SETcc r/m8 uses the same bounded condition model as Jcc.
                if second >= 0x90 && second <= 0x9F {
                    let modRM = try readByte(bytes, at: &ip)
                    guard ((modRM >> 3) & 7) == 0 else {
                        throw SandboxError.unsupportedInstruction("SETcc ModRM extension")
                    }
                    guard let take = condition(for: second & 0x0F, flags: flags) else {
                        throw SandboxError.unsupportedInstruction(String(format: "SETcc 0F %02X", second))
                    }
                    let mode = modRM >> 6
                    let rmLow = Int(modRM & 7)
                    let value: UInt8 = take ? 1 : 0
                    if mode == 0b11 {
                        let destination = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                        setByteRegisterValue(value, index: destination, hasREX: rex != 0, registers: &registers)
                    } else {
                        guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                        let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                           rmLow: rmLow, rex: rex, registers: registers,
                                                           programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                        try mapped.writeUInt8(value, at: address)
                        memoryState = mapped
                    }
                    executed += 1
                    continue
                }

                // BSF/BSR locate the least/most significant set bit in a 16/32/64-bit operand.
                // The zero-source case sets ZF and leaves the destination unchanged.
                if second == 0xBC || second == 0xBD {
                    guard !operand16 else {
                        throw SandboxError.unsupportedInstruction("16-bit BSF/BSR")
                    }
                    let modRM = try readByte(bytes, at: &ip)
                    let mode = modRM >> 6
                    let destination = Int((modRM >> 3) & 7) + ((rex & 0x04) == 0 ? 0 : 8)
                    let rmLow = Int(modRM & 7)
                    let width64 = (rex & 0x08) != 0
                    let source: UInt64
                    if mode == 0b11 {
                        let sourceRegister = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                        source = width64 ? registers[sourceRegister]
                                         : UInt64(UInt32(truncatingIfNeeded: registers[sourceRegister]))
                    } else {
                        guard let mapped = memoryState else { throw SandboxError.memoryNotMapped }
                        let address = try effectiveAddress(
                            bytes: bytes, ip: &ip, mod: mode, rmLow: rmLow, rex: rex,
                            registers: registers, programBaseAddress: programBaseAddress,
                            segmentBase: segmentBase
                        )
                        source = width64 ? try mapped.readUInt64(at: address)
                                         : UInt64(try mapped.readUInt32(at: address))
                    }
                    flags.zero = source == 0
                    if source != 0 {
                        let bitIndex: UInt64
                        if second == 0xBC {
                            bitIndex = UInt64(source.trailingZeroBitCount)
                        } else {
                            bitIndex = UInt64((width64 ? 63 : 31) -
                                (width64 ? source.leadingZeroBitCount
                                         : UInt32(truncatingIfNeeded: source).leadingZeroBitCount))
                        }
                        registers[destination] = width64
                            ? bitIndex
                            : UInt64(UInt32(truncatingIfNeeded: bitIndex))
                    }
                    executed += 1
                    continue
                }

                if [UInt8(0xB6),0xB7,0xBE,0xBF].contains(second) {
                    let modRM = try readByte(bytes, at: &ip)
                    let mode = modRM >> 6
                    let destination = Int((modRM >> 3) & 7) + ((rex & 0x04) == 0 ? 0 : 8)
                    let rmLow = Int(modRM & 7)
                    let isByte = second == 0xB6 || second == 0xBE
                    let raw: UInt64
                    if mode == 0b11 {
                        let source = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                        raw = isByte
                            ? UInt64(byteRegisterValue(index: source, hasREX: rex != 0, registers: registers))
                            : registers[source] & 0xFFFF
                    } else {
                        guard let mapped = memoryState else { throw SandboxError.memoryNotMapped }
                        let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                           rmLow: rmLow, rex: rex, registers: registers,
                                                           programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                        raw = isByte ? UInt64(try mapped.readUInt8(at: address))
                                     : UInt64(try mapped.readUInt16(at: address))
                    }
                    let isSigned = second == 0xBE || second == 0xBF
                    if isSigned {
                        let signed = isByte ? Int64(Int8(bitPattern: UInt8(raw)))
                                            : Int64(Int16(bitPattern: UInt16(raw)))
                        registers[destination] = (rex & 0x08) != 0
                            ? UInt64(bitPattern: signed)
                            : UInt64(UInt32(bitPattern: Int32(signed)))
                    } else {
                        registers[destination] = raw
                    }
                    executed += 1
                    continue
                }
                // CMPXCHG r/m8/16/32/64, r8/16/32/64.
                // The guest interpreter is single-threaded; this models the instruction's
                // register/memory result and flags, but does not claim cross-thread atomicity.
                if second == 0xB0 || second == 0xB1 {
                    let modRM = try readByte(bytes, at: &ip)
                    let mode = modRM >> 6
                    let sourceIndex = Int((modRM >> 3) & 7) + ((rex & 0x04) == 0 ? 0 : 8)
                    let rmLow = Int(modRM & 7)
                    let destinationIndex = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                    let isByte = second == 0xB0
                    let width = isByte ? 8 : (operand16 ? 16 : ((rex & 0x08) != 0 ? 64 : 32))
                    let mask: UInt64 = width == 64 ? UInt64.max : ((UInt64(1) << width) - 1)
                    let signBit = UInt64(1) << (width - 1)
                    let accumulator = isByte
                        ? UInt64(byteRegisterValue(index: 0, hasREX: rex != 0, registers: registers))
                        : (width == 64 ? registers[0] : (registers[0] & mask))
                    let destination: UInt64
                    var mapped = memoryState
                    let address: UInt64?
                    if mode == 0b11 {
                        address = nil
                        destination = isByte
                            ? UInt64(byteRegisterValue(index: destinationIndex, hasREX: rex != 0, registers: registers))
                            : (registers[destinationIndex] & mask)
                    } else {
                        guard mapped != nil else { throw SandboxError.memoryNotMapped }
                        address = try effectiveAddress(
                            bytes: bytes, ip: &ip, mod: mode, rmLow: rmLow, rex: rex,
                            registers: registers, programBaseAddress: programBaseAddress,
                            segmentBase: segmentBase
                        )
                        switch width {
                        case 8: destination = UInt64(try mapped!.readUInt8(at: address!))
                        case 16: destination = UInt64(try mapped!.readUInt16(at: address!))
                        case 32: destination = UInt64(try mapped!.readUInt32(at: address!))
                        default: destination = try mapped!.readUInt64(at: address!)
                        }
                    }

                    let difference = (accumulator &- destination) & mask
                    flags.carry = accumulator < destination
                    flags.overflow = ((accumulator ^ destination) & (accumulator ^ difference) & signBit) != 0
                    flags.zero = difference == 0
                    flags.parity = UInt8(truncatingIfNeeded: difference).nonzeroBitCount % 2 == 0
                    flags.sign = (difference & signBit) != 0

                    if flags.zero {
                        let replacement = isByte
                            ? UInt64(byteRegisterValue(index: sourceIndex, hasREX: rex != 0, registers: registers))
                            : (registers[sourceIndex] & mask)
                        if let address {
                            switch width {
                            case 8: try mapped!.writeUInt8(UInt8(truncatingIfNeeded: replacement), at: address)
                            case 16: try mapped!.writeUInt16(UInt16(truncatingIfNeeded: replacement), at: address)
                            case 32: try mapped!.writeUInt32(UInt32(truncatingIfNeeded: replacement), at: address)
                            default: try mapped!.writeUInt64(replacement, at: address)
                            }
                        } else if isByte {
                            setByteRegisterValue(UInt8(truncatingIfNeeded: replacement), index: destinationIndex,
                                                 hasREX: rex != 0, registers: &registers)
                        } else if width == 16 {
                            registers[destinationIndex] = (registers[destinationIndex] & ~UInt64(0xFFFF)) | replacement
                        } else {
                            registers[destinationIndex] = replacement
                        }
                    } else if isByte {
                        setByteRegisterValue(UInt8(truncatingIfNeeded: destination), index: 0,
                                             hasREX: rex != 0, registers: &registers)
                    } else if width == 16 {
                        registers[0] = (registers[0] & ~UInt64(0xFFFF)) | destination
                    } else {
                        registers[0] = destination
                    }
                    memoryState = mapped
                    executed += 1
                    continue
                }

                // IMUL r32/r64, r/m32/r/m64. This bounded subset accepts register operands.
                if second == 0xAF {
                    let modRM = try readByte(bytes, at: &ip)
                    guard (modRM >> 6) == 0b11 else { throw SandboxError.unsupportedAddressingMode }
                    let destination = Int((modRM >> 3) & 7) + ((rex & 0x04) == 0 ? 0 : 8)
                    let source = Int(modRM & 7) + ((rex & 0x01) == 0 ? 0 : 8)
                    if (rex & 0x08) != 0 {
                        let lhs = Int64(bitPattern: registers[destination])
                        let rhs = Int64(bitPattern: registers[source])
                        let (product, overflow) = lhs.multipliedReportingOverflow(by: rhs)
                        registers[destination] = UInt64(bitPattern: product)
                        flags.carry = overflow
                        flags.overflow = overflow
                    } else {
                        let lhs = Int64(Int32(bitPattern: UInt32(truncatingIfNeeded: registers[destination])))
                        let rhs = Int64(Int32(bitPattern: UInt32(truncatingIfNeeded: registers[source])))
                        let product = lhs * rhs
                        let truncated = Int32(truncatingIfNeeded: product)
                        let overflow = product != Int64(truncated)
                        registers[destination] = UInt64(UInt32(bitPattern: truncated))
                        flags.carry = overflow
                        flags.overflow = overflow
                    }
                    executed += 1
                    continue
                }
                guard second >= 0x80 && second <= 0x8F else {
                    throw SandboxError.unsupportedInstruction(String(format: "0F %02X", second))
                }
                let displacement = Int32(bitPattern: try readUInt32(bytes, at: &ip))
                guard let take = condition(for: second & 0x0F, flags: flags) else {
                    throw SandboxError.unsupportedInstruction(String(format: "near Jcc 0F %02X", second))
                }
                if take {
                    try branch(to: Int64(ip) + Int64(displacement), bytesCount: bytes.count, ip: &ip)
                }
                executed += 1
                continue
            }

            // Three-operand signed IMUL with imm8/imm32; supports register or mapped-memory sources.
            if opcode == 0x69 || opcode == 0x6B {
                let modRM = try readByte(bytes, at: &ip)
                let mode = modRM >> 6
                let destination = Int((modRM >> 3) & 7) + ((rex & 0x04) == 0 ? 0 : 8)
                let rmLow = Int(modRM & 7)
                let source: UInt64
                if mode == 0b11 {
                    let sourceRegister = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                    source = registers[sourceRegister]
                } else {
                    guard let mapped = memoryState else { throw SandboxError.memoryNotMapped }
                    let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                       rmLow: rmLow, rex: rex, registers: registers,
                                                       programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    source = (rex & 0x08) != 0
                        ? try mapped.readUInt64(at: address)
                        : UInt64(try mapped.readUInt32(at: address))
                }
                let immediate: Int64
                if opcode == 0x6B {
                    immediate = Int64(Int8(bitPattern: try readByte(bytes, at: &ip)))
                } else {
                    immediate = Int64(Int32(bitPattern: try readUInt32(bytes, at: &ip)))
                }
                if (rex & 0x08) != 0 {
                    let lhs = Int64(bitPattern: source)
                    let (product, overflow) = lhs.multipliedReportingOverflow(by: immediate)
                    registers[destination] = UInt64(bitPattern: product)
                    flags.carry = overflow
                    flags.overflow = overflow
                } else {
                    let lhs = Int64(Int32(bitPattern: UInt32(truncatingIfNeeded: source)))
                    let product = lhs * immediate
                    let truncated = Int32(truncatingIfNeeded: product)
                    let overflow = product != Int64(truncated)
                    registers[destination] = UInt64(UInt32(bitPattern: truncated))
                    flags.carry = overflow
                    flags.overflow = overflow
                }
                executed += 1
                continue
            }

            // Byte-width INC/DEC (FE /0 and /1); CF is preserved.
            if opcode == 0xFE {
                let modRM = try readByte(bytes, at: &ip)
                let operation = (modRM >> 3) & 7
                guard operation == 0 || operation == 1 else {
                    throw SandboxError.unsupportedInstruction("byte group-4 operation \(operation)")
                }
                let mode = modRM >> 6
                let rmLow = Int(modRM & 7)
                let destination = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                var mapped = memoryState
                let address: UInt64?
                let original: UInt8
                if mode == 0b11 {
                    address = nil
                    original = byteRegisterValue(index: destination, hasREX: rex != 0, registers: registers)
                } else {
                    guard mapped != nil else { throw SandboxError.memoryNotMapped }
                    address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                    rmLow: rmLow, rex: rex, registers: registers,
                                                    programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    original = try mapped!.readUInt8(at: address!)
                }
                let value = operation == 0 ? original &+ 1 : original &- 1
                flags.overflow = operation == 0 ? original == 0x7F : original == 0x80
                flags.zero = value == 0
                flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
                flags.sign = (value & 0x80) != 0
                if let address { try mapped!.writeUInt8(value, at: address) }
                else { setByteRegisterValue(value, index: destination, hasREX: rex != 0, registers: &registers) }
                memoryState = mapped
                executed += 1
                continue
            }

            // Group-5 indirect CALL/JMP/PUSH plus INC/DEC on register/memory operands.
            if opcode == 0xFF {
                guard !operand16 else { throw SandboxError.unsupportedAddressingMode }
                let modRM = try readByte(bytes, at: &ip)
                let operation = (modRM >> 3) & 7
                let mode = modRM >> 6
                let rmLow = Int(modRM & 7)
                let destination = rmLow + ((rex & 0x01) == 0 ? 0 : 8)

                if operation == 2 || operation == 4 || operation == 6 {
                    let operand: UInt64
                    if mode == 0b11 {
                        operand = registers[destination]
                    } else {
                        guard let mapped = memoryState else { throw SandboxError.memoryNotMapped }
                        let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                            rmLow: rmLow, rex: rex, registers: registers,
                                                            programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                        operand = try mapped.readUInt64(at: address)
                    }

                    if operation == 6 {
                        try pushStackValue(operand)
                    } else {
                        let (targetOffset, underflow) = operand.subtractingReportingOverflow(programBaseAddress)
                        if !underflow && targetOffset < UInt64(bytes.count) {
                            if operation == 2 {
                                guard callStack.count < maximumCallDepth else {
                                    throw SandboxError.callStackOverflow
                                }
                                let (returnAddress, overflow) = programBaseAddress.addingReportingOverflow(UInt64(ip))
                                guard !overflow else { throw SandboxError.invalidBranchTarget }
                                if usesGuestStack { try pushStackValue(returnAddress) }
                                callStack.append(ip)
                            }
                            ip = Int(targetOffset)
                        } else if (operation == 2 || operation == 4), var dispatcher = importDispatcherState {
                            let returnAddress: UInt64?
                            if operation == 2 {
                                let (address, overflow) = programBaseAddress.addingReportingOverflow(UInt64(ip))
                                guard !overflow else { throw SandboxError.invalidBranchTarget }
                                returnAddress = address
                            } else {
                                returnAddress = nil
                            }
                            let outcome = try dispatcher.invoke(
                                target: operand,
                                isCall: operation == 2,
                                returnAddress: returnAddress,
                                registers: &registers,
                                memory: &memoryState
                            )
                            guard outcome != .notHandled else {
                                throw SandboxError.invalidBranchTarget
                            }
                            if outcome == .exitProcess {
                                return Result(registers: registers, instructionsExecuted: executed + 1,
                                              stoppedByReturn: false, flags: flags, memory: memoryState,
                                              exitCode: UInt32(truncatingIfNeeded: registers[Register.rcx.rawValue]))
                            }
                            importDispatcherState = dispatcher
                            if outcome == .tailReturn {
                                executed += 1
                                if let returnOffset = callStack.popLast() {
                                    if usesGuestStack {
                                        let storedReturn = try popStackValue()
                                        let (expectedReturn, overflow) = programBaseAddress.addingReportingOverflow(UInt64(returnOffset))
                                        guard !overflow, storedReturn == expectedReturn else {
                                            throw SandboxError.invalidBranchTarget
                                        }
                                    }
                                    ip = returnOffset
                                    continue
                                }
                                return Result(registers: registers, instructionsExecuted: executed,
                                              stoppedByReturn: true, flags: flags, memory: memoryState)
                            }
                        } else {
                            throw SandboxError.invalidBranchTarget
                        }
                    }
                    executed += 1
                    continue
                }

                guard operation == 0 || operation == 1 else {
                    throw SandboxError.unsupportedInstruction("group-5 operation \(operation)")
                }
                let width64 = (rex & 0x08) != 0
                var mapped = memoryState
                let address: UInt64?
                let original: UInt64
                if mode == 0b11 {
                    address = nil
                    original = registers[destination]
                } else {
                    guard mapped != nil else { throw SandboxError.memoryNotMapped }
                    address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                    rmLow: rmLow, rex: rex, registers: registers,
                                                    programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    original = width64
                        ? try mapped!.readUInt64(at: address!)
                        : UInt64(try mapped!.readUInt32(at: address!))
                }

                let value: UInt64
                if width64 {
                    value = operation == 0 ? original &+ 1 : original &- 1
                    flags.overflow = operation == 0
                        ? original == 0x7FFF_FFFF_FFFF_FFFF
                        : original == 0x8000_0000_0000_0000
                    flags.sign = (value >> 63) != 0
                } else {
                    let operand = UInt32(truncatingIfNeeded: original)
                    let result = operation == 0 ? operand &+ 1 : operand &- 1
                    value = UInt64(result)
                    flags.overflow = operation == 0
                        ? operand == 0x7FFF_FFFF
                        : operand == 0x8000_0000
                    flags.sign = (result >> 31) != 0
                }
                flags.zero = value == 0
                flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
                // INC/DEC preserve CF by architectural definition.
                if let address {
                    if width64 { try mapped!.writeUInt64(value, at: address) }
                    else { try mapped!.writeUInt32(UInt32(truncatingIfNeeded: value), at: address) }
                } else {
                    registers[destination] = value
                }
                memoryState = mapped
                executed += 1
                continue
            }

            // Group-2 immediate/count-one shifts on register operands: SHL, SHR, SAR.
            if opcode == 0xC1 || opcode == 0xD1 {
                let modRM = try readByte(bytes, at: &ip)
                guard (modRM >> 6) == 0b11 else { throw SandboxError.unsupportedAddressingMode }
                let operation = (modRM >> 3) & 7
                guard operation == 4 || operation == 5 || operation == 7 else {
                    throw SandboxError.unsupportedInstruction("group-2 shift operation \(operation)")
                }
                let destination = Int(modRM & 7) + ((rex & 0x01) == 0 ? 0 : 8)
                let width64 = (rex & 0x08) != 0
                let width = width64 ? 64 : 32
                let mask = width64 ? 0x3F : 0x1F
                let count = Int((opcode == 0xD1 ? 1 : try readByte(bytes, at: &ip)) & UInt8(mask))
                if count > 0 {
                    let original = width64 ? registers[destination] : UInt64(UInt32(truncatingIfNeeded: registers[destination]))
                    let value: UInt64
                    let carry: Bool
                    switch operation {
                    case 4: // SHL
                        carry = ((original >> (width - count)) & 1) != 0
                        value = width64 ? (original << count) : UInt64(UInt32(truncatingIfNeeded: original) << count)
                        flags.overflow = count == 1 ? (((value >> (width - 1)) & 1) != (carry ? 1 : 0)) : false
                    case 5: // SHR
                        carry = ((original >> (count - 1)) & 1) != 0
                        value = original >> count
                        flags.overflow = count == 1 ? ((original >> (width - 1)) & 1) != 0 : false
                    default: // SAR
                        carry = ((original >> (count - 1)) & 1) != 0
                        if width64 {
                            value = UInt64(bitPattern: Int64(bitPattern: original) >> count)
                        } else {
                            value = UInt64(UInt32(bitPattern: Int32(bitPattern: UInt32(truncatingIfNeeded: original)) >> count))
                        }
                        flags.overflow = false
                    }
                    registers[destination] = width64 ? value : UInt64(UInt32(truncatingIfNeeded: value))
                    flags.carry = carry
                    flags.zero = value == 0
                    flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
                    flags.sign = ((value >> (width - 1)) & 1) != 0
                }
                executed += 1
                continue
            }

            // MOV r/m8, imm8 (C6 /0).
            if opcode == 0xC6 {
                let modRM = try readByte(bytes, at: &ip)
                guard ((modRM >> 3) & 7) == 0 else {
                    throw SandboxError.unsupportedInstruction("C6 group operation")
                }
                let mode = modRM >> 6
                let rmLow = Int(modRM & 7)
                let destination = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                if mode == 0b11 {
                    let immediate = try readByte(bytes, at: &ip)
                    setByteRegisterValue(immediate, index: destination, hasREX: rex != 0, registers: &registers)
                } else {
                    guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                    let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                       rmLow: rmLow, rex: rex, registers: registers,
                                                       programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    let immediate = try readByte(bytes, at: &ip)
                    try mapped.writeUInt8(immediate, at: address)
                    memoryState = mapped
                }
                executed += 1
                continue
            }

            // MOV r/m16/32/64, immediate; memory addressing bytes precede the immediate.
            if opcode == 0xC7 {
                let modRM = try readByte(bytes, at: &ip)
                guard ((modRM >> 3) & 7) == 0 else {
                    throw SandboxError.unsupportedInstruction("C7 group operation")
                }
                let mode = modRM >> 6
                let rmLow = Int(modRM & 7)
                let destination = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                var mapped = memoryState
                let address: UInt64?
                if mode == 0b11 {
                    address = nil
                } else {
                    guard mapped != nil else { throw SandboxError.memoryNotMapped }
                    address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                   rmLow: rmLow, rex: rex, registers: registers,
                                                   programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                }

                if operand16 && (rex & 0x08) == 0 {
                    let immediate = try readUInt16(bytes, at: &ip)
                    if let address {
                        try mapped!.writeUInt16(immediate, at: address)
                    } else {
                        registers[destination] = (registers[destination] & ~UInt64(0xFFFF)) | UInt64(immediate)
                    }
                } else {
                    let rawImmediate = try readUInt32(bytes, at: &ip)
                    if let address {
                        if (rex & 0x08) != 0 {
                            try mapped!.writeUInt64(UInt64(bitPattern: Int64(Int32(bitPattern: rawImmediate))), at: address)
                        } else {
                            try mapped!.writeUInt32(rawImmediate, at: address)
                        }
                    } else {
                        registers[destination] = (rex & 0x08) != 0
                            ? UInt64(bitPattern: Int64(Int32(bitPattern: rawImmediate)))
                            : UInt64(rawImmediate)
                    }
                }
                memoryState = mapped
                executed += 1
                continue
            }

            // Byte-width Group-3 TEST/NOT/NEG (F6).
            if opcode == 0xF6 {
                let modRM = try readByte(bytes, at: &ip)
                let operation = (modRM >> 3) & 7
                guard operation == 0 || operation == 2 || operation == 3 ||
                      operation == 4 || operation == 5 else {
                    throw SandboxError.unsupportedInstruction("byte group-3 operation \(operation)")
                }
                let mode = modRM >> 6
                let rmLow = Int(modRM & 7)
                let destination = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                var mapped = memoryState
                let address: UInt64?
                let original: UInt8
                if mode == 0b11 {
                    address = nil
                    original = byteRegisterValue(index: destination, hasREX: rex != 0, registers: registers)
                } else {
                    guard mapped != nil else { throw SandboxError.memoryNotMapped }
                    address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                    rmLow: rmLow, rex: rex, registers: registers,
                                                    programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    original = try mapped!.readUInt8(at: address!)
                }
                if operation == 4 || operation == 5 {
                    // MUL/IMUL r/m8 stores the full 16-bit product in AX.
                    let accumulator = UInt8(truncatingIfNeeded: registers[Register.rax.rawValue])
                    let product: UInt16
                    let overflow: Bool
                    if operation == 4 {
                        let full = UInt16(accumulator) * UInt16(original)
                        product = full
                        overflow = (full >> 8) != 0
                    } else {
                        let full = Int16(Int8(bitPattern: accumulator)) *
                                   Int16(Int8(bitPattern: original))
                        product = UInt16(truncatingIfNeeded: full)
                        let low = UInt8(truncatingIfNeeded: full)
                        overflow = Int8(bitPattern: UInt8(truncatingIfNeeded: full >> 8)) !=
                                   (low & 0x80 == 0 ? 0 : -1)
                    }
                    registers[Register.rax.rawValue] =
                        (registers[Register.rax.rawValue] & ~UInt64(0xFFFF)) | UInt64(product)
                    flags.carry = overflow
                    flags.overflow = overflow
                } else {
                    let result: UInt8
                    switch operation {
                    case 0:
                        let immediate = try readByte(bytes, at: &ip)
                        result = original & immediate
                        flags.carry = false
                        flags.overflow = false
                        flags.zero = result == 0
                        flags.parity = UInt8(truncatingIfNeeded: result).nonzeroBitCount % 2 == 0
                        flags.sign = (result & 0x80) != 0
                    case 2:
                        result = ~original
                    default:
                        result = 0 &- original
                        flags.carry = original != 0
                        flags.overflow = original == 0x80
                        flags.zero = result == 0
                        flags.parity = UInt8(truncatingIfNeeded: result).nonzeroBitCount % 2 == 0
                        flags.sign = (result & 0x80) != 0
                    }
                    if operation != 0 {
                        if let address { try mapped!.writeUInt8(result, at: address) }
                        else { setByteRegisterValue(result, index: destination, hasREX: rex != 0, registers: &registers) }
                    }
                }
                memoryState = mapped
                executed += 1
                continue
            }

            // Group-3 TEST/NOT/NEG for 32-bit and 64-bit register or mapped-memory operands.
            if opcode == 0xF7 {
                guard !operand16 else { throw SandboxError.unsupportedAddressingMode }
                let modRM = try readByte(bytes, at: &ip)
                let operation = (modRM >> 3) & 7
                guard operation == 0 || operation == 2 || operation == 3 ||
                      operation == 4 || operation == 5 else {
                    throw SandboxError.unsupportedInstruction("group-3 operation \(operation)")
                }
                let mode = modRM >> 6
                let rmLow = Int(modRM & 7)
                let destination = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
                let width64 = (rex & 0x08) != 0
                var mapped = memoryState
                let address: UInt64?
                let original: UInt64
                if mode == 0b11 {
                    address = nil
                    original = registers[destination]
                } else {
                    guard mapped != nil else { throw SandboxError.memoryNotMapped }
                    address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                    rmLow: rmLow, rex: rex, registers: registers,
                                                    programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    original = width64
                        ? try mapped!.readUInt64(at: address!)
                        : UInt64(try mapped!.readUInt32(at: address!))
                }

                if operation == 4 || operation == 5 {
                    // One-operand MUL/IMUL writes the double-width product to RDX:RAX or EDX:EAX.
                    let accumulator = registers[Register.rax.rawValue]
                    let high: UInt64
                    let low: UInt64
                    let overflow: Bool
                    if width64 {
                        if operation == 4 {
                            let full = accumulator.multipliedFullWidth(by: original)
                            high = full.high
                            low = full.low
                            overflow = high != 0
                        } else {
                            let full = Int64(bitPattern: accumulator)
                                .multipliedFullWidth(by: Int64(bitPattern: original))
                            high = UInt64(bitPattern: full.high)
                            low = full.low
                            overflow = full.high != (Int64(bitPattern: full.low) < 0 ? -1 : 0)
                        }
                        registers[Register.rax.rawValue] = low
                        registers[Register.rdx.rawValue] = high
                    } else {
                        let lhs = UInt32(truncatingIfNeeded: accumulator)
                        let rhs = UInt32(truncatingIfNeeded: original)
                        if operation == 4 {
                            let full = lhs.multipliedFullWidth(by: rhs)
                            high = UInt64(full.high)
                            low = UInt64(full.low)
                            overflow = full.high != 0
                        } else {
                            let full = Int32(bitPattern: lhs)
                                .multipliedFullWidth(by: Int32(bitPattern: rhs))
                            high = UInt64(UInt32(bitPattern: full.high))
                            low = UInt64(full.low)
                            overflow = full.high != (Int32(bitPattern: full.low) < 0 ? -1 : 0)
                        }
                        registers[Register.rax.rawValue] = low
                        registers[Register.rdx.rawValue] = high
                    }
                    flags.carry = overflow
                    flags.overflow = overflow
                } else {
                    let result: UInt64
                    switch operation {
                    case 0: // TEST r/m, imm32
                        let raw = try readUInt32(bytes, at: &ip)
                        let immediate = width64
                            ? UInt64(bitPattern: Int64(Int32(bitPattern: raw)))
                            : UInt64(raw)
                        result = original & immediate
                        flags.carry = false
                        flags.overflow = false
                        flags.zero = result == 0
                        flags.parity = UInt8(truncatingIfNeeded: result).nonzeroBitCount % 2 == 0
                        flags.sign = width64 ? (result >> 63) != 0 : (result >> 31) != 0
                    case 2: // NOT r/m: flags are unchanged.
                        result = width64 ? ~original : UInt64(~UInt32(truncatingIfNeeded: original))
                    default: // NEG r/m
                        if width64 {
                            result = 0 &- original
                            flags.carry = original != 0
                            flags.overflow = original == 0x8000_0000_0000_0000
                            flags.sign = (result >> 63) != 0
                        } else {
                            let operand = UInt32(truncatingIfNeeded: original)
                            let value = UInt32.zero &- operand
                            result = UInt64(value)
                            flags.carry = operand != 0
                            flags.overflow = operand == 0x8000_0000
                            flags.sign = (value >> 31) != 0
                        }
                        flags.zero = result == 0
                        flags.parity = UInt8(truncatingIfNeeded: result).nonzeroBitCount % 2 == 0
                    }

                    if operation != 0 {
                        if let address {
                            if width64 { try mapped!.writeUInt64(result, at: address) }
                            else { try mapped!.writeUInt32(UInt32(truncatingIfNeeded: result), at: address) }
                        } else {
                            registers[destination] = width64 ? result : UInt64(UInt32(truncatingIfNeeded: result))
                        }
                    }
                }
                memoryState = mapped
                executed += 1
                continue
            }

            // Group-1 immediate arithmetic on register or mapped-memory operands.
            // FNINIT (DB E3). No other x87 state is modelled, so resetting it to the
            // default control word has no observable effect; other x87 forms still fail closed.
            if opcode == 0xDB && ip < bytes.count && bytes[ip] == 0xE3 {
                ip += 1
                executed += 1
                continue
            }

            // Accumulator-immediate forms: ADD/OR/AND/SUB/XOR/CMP AL|AX|EAX|RAX, imm and TEST.
            let accumulatorOperations: [UInt8: UInt8] = [
                0x04: 0, 0x05: 0, 0x0C: 1, 0x0D: 1, 0x24: 4, 0x25: 4,
                0x2C: 5, 0x2D: 5, 0x34: 6, 0x35: 6, 0x3C: 7, 0x3D: 7, 0xA8: 8, 0xA9: 8
            ]
            if let operation = accumulatorOperations[opcode] {
                let byteForm = (opcode & 1) == 0
                let width64 = !byteForm && !operand16 && (rex & 0x08) != 0
                let rax = Register.rax.rawValue
                if byteForm || operand16 {
                    let bits: UInt64 = byteForm ? 8 : 16
                    let shift = 32 - bits
                    let mask: UInt64 = (1 << bits) - 1
                    let immediate: UInt64
                    if byteForm {
                        immediate = UInt64(try readByte(bytes, at: &ip))
                    } else {
                        let low = try readByte(bytes, at: &ip)
                        let high = try readByte(bytes, at: &ip)
                        immediate = UInt64(low) | (UInt64(high) << 8)
                    }
                    let outcome = try applyArithmetic(operation, lhs: (registers[rax] & mask) << shift,
                                                      rhs: immediate << shift, width64: false, flags: &flags)
                    let result = (outcome.value >> shift) & mask
                    flags.parity = UInt8(truncatingIfNeeded: result).nonzeroBitCount % 2 == 0
                    if outcome.writes { registers[rax] = (registers[rax] & ~mask) | result }
                } else {
                    let raw = try readUInt32(bytes, at: &ip)
                    let immediate = width64 ? UInt64(bitPattern: Int64(Int32(bitPattern: raw))) : UInt64(raw)
                    let outcome = try applyArithmetic(operation, lhs: width64 ? registers[rax] : registers[rax] & 0xFFFF_FFFF,
                                                      rhs: immediate, width64: width64, flags: &flags)
                    if outcome.writes {
                        registers[rax] = width64 ? outcome.value : outcome.value & 0xFFFF_FFFF
                    }
                }
                executed += 1
                continue
            }

            // 8-bit ADD/OR/AND/SUB/XOR/CMP r/m8, imm8 (opcode 80). Same exact-flags technique
            // as the 16-bit forms, with the operand in the top byte of a 32-bit value.
            if opcode == 0x80 {
                let modRM = try readByte(bytes, at: &ip)
                let mode = modRM >> 6
                let operation = (modRM >> 3) & 7
                guard [0, 1, 4, 5, 6, 7].contains(operation) else {
                    throw SandboxError.unsupportedInstruction("8-bit ADC/SBB with immediate")
                }
                let index = Int(modRM & 7) + ((rex & 0x01) == 0 ? 0 : 8)
                var mapped = memoryState
                let address: UInt64?
                let lhs: UInt8
                if mode == 0b11 {
                    address = nil
                    lhs = byteRegisterValue(index: index, hasREX: rex != 0, registers: registers)
                } else {
                    guard mapped != nil else { throw SandboxError.memoryNotMapped }
                    address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                    rmLow: Int(modRM & 7), rex: rex, registers: registers,
                                                    programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    lhs = try mapped!.readUInt8(at: address!)
                }
                let immediate = try readByte(bytes, at: &ip)
                let outcome = try applyArithmetic(operation, lhs: UInt64(lhs) << 24, rhs: UInt64(immediate) << 24,
                                                  width64: false, flags: &flags)
                let result = UInt8(truncatingIfNeeded: outcome.value >> 24)
                flags.parity = result.nonzeroBitCount % 2 == 0
                if outcome.writes {
                    if let address {
                        try mapped!.writeUInt8(result, at: address)
                    } else {
                        setByteRegisterValue(result, index: index, hasREX: rex != 0, registers: &registers)
                    }
                }
                memoryState = mapped
                executed += 1
                continue
            }

            if (opcode == 0x81 || opcode == 0x83) && operand16 {
                // 16-bit ADD/OR/AND/SUB/XOR/CMP r/m16, imm. Operands are placed in the upper
                // half of a 32-bit value so the 32-bit flag logic yields exact 16-bit
                // carry/overflow/sign/zero; parity is recomputed from the real low byte.
                let modRM = try readByte(bytes, at: &ip)
                let mode = modRM >> 6
                let operation = (modRM >> 3) & 7
                guard [0, 1, 4, 5, 6, 7].contains(operation) else {
                    throw SandboxError.unsupportedInstruction("16-bit ADC/SBB with immediate")
                }
                let destination = Int(modRM & 7) + ((rex & 0x01) == 0 ? 0 : 8)
                var mapped = memoryState
                let address: UInt64?
                let lhs: UInt16
                if mode == 0b11 {
                    address = nil
                    lhs = UInt16(truncatingIfNeeded: registers[destination])
                } else {
                    guard mapped != nil else { throw SandboxError.memoryNotMapped }
                    address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                    rmLow: Int(modRM & 7), rex: rex, registers: registers,
                                                    programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    lhs = try mapped!.readUInt16(at: address!)
                }
                let immediate: UInt16
                if opcode == 0x83 {
                    immediate = UInt16(bitPattern: Int16(Int8(bitPattern: try readByte(bytes, at: &ip))))
                } else {
                    let low = try readByte(bytes, at: &ip)
                    let high = try readByte(bytes, at: &ip)
                    immediate = UInt16(low) | (UInt16(high) << 8)
                }
                let outcome = try applyArithmetic(operation, lhs: UInt64(lhs) << 16, rhs: UInt64(immediate) << 16,
                                                  width64: false, flags: &flags)
                let result = UInt16(truncatingIfNeeded: outcome.value >> 16)
                flags.parity = UInt8(truncatingIfNeeded: result).nonzeroBitCount % 2 == 0
                if outcome.writes {
                    if let address {
                        try mapped!.writeUInt16(result, at: address)
                    } else {
                        registers[destination] = (registers[destination] & ~UInt64(0xFFFF)) | UInt64(result)
                    }
                }
                memoryState = mapped
                executed += 1
                continue
            }

            if opcode == 0x81 || opcode == 0x83 {
                let modRM = try readByte(bytes, at: &ip)
                let mode = modRM >> 6
                let operation = (modRM >> 3) & 7
                let destination = Int(modRM & 7) + ((rex & 0x01) == 0 ? 0 : 8)
                let rmLow = Int(modRM & 7)
                let width64 = (rex & 0x08) != 0
                var mapped = memoryState
                let address: UInt64?
                let lhs: UInt64
                if mode == 0b11 {
                    address = nil
                    lhs = registers[destination]
                } else {
                    guard mapped != nil else { throw SandboxError.memoryNotMapped }
                    address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                    rmLow: rmLow, rex: rex, registers: registers,
                                                    programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    if width64 {
                        lhs = try mapped!.readUInt64(at: address!)
                    } else {
                        lhs = UInt64(try mapped!.readUInt32(at: address!))
                    }
                }
                let immediate: UInt64
                if opcode == 0x83 {
                    let signed = Int64(Int8(bitPattern: try readByte(bytes, at: &ip)))
                    immediate = width64 ? UInt64(bitPattern: signed) : UInt64(UInt32(bitPattern: Int32(signed)))
                } else {
                    let raw = try readUInt32(bytes, at: &ip)
                    immediate = width64
                        ? UInt64(bitPattern: Int64(Int32(bitPattern: raw)))
                        : UInt64(raw)
                }
                let outcome = try applyArithmetic(operation, lhs: lhs, rhs: immediate,
                                                  width64: width64, flags: &flags)
                if outcome.writes {
                    if let address {
                        if width64 { try mapped!.writeUInt64(outcome.value, at: address) }
                        else { try mapped!.writeUInt32(UInt32(truncatingIfNeeded: outcome.value), at: address) }
                    } else {
                        registers[destination] = outcome.value
                    }
                }
                memoryState = mapped
                executed += 1
                continue
            }

            let isMove = opcode == 0x89 || opcode == 0x8B
            let isByteMove = opcode == 0x88 || opcode == 0x8A
            let isByteLogic = opcode == 0x32 || opcode == 0x84
            let isXCHG = opcode == 0x86 || opcode == 0x87
            let isLEA = opcode == 0x8D
            let isMOVSXD = opcode == 0x63 && (rex & 0x08) != 0
            let isArithmetic = opcode == 0x01 || opcode == 0x09 || opcode == 0x11 || opcode == 0x13 || opcode == 0x21 ||
                               opcode == 0x19 || opcode == 0x1B || opcode == 0x29 || opcode == 0x31 || opcode == 0x39 ||
                               opcode == 0x3B || opcode == 0x85
            guard isMove || isByteMove || isByteLogic || isXCHG || isLEA || isMOVSXD || isArithmetic else {
                throw SandboxError.unsupportedInstruction(String(format: "0x%02X at byte %d", opcode, start))
            }

            let modRM = try readByte(bytes, at: &ip)
            let mode = modRM >> 6
            let reg = Int((modRM >> 3) & 7) + ((rex & 0x04) == 0 ? 0 : 8)
            let rmLow = Int(modRM & 7)
            let rm = rmLow + ((rex & 0x01) == 0 ? 0 : 8)

            // Byte XOR r8,r/m8 and TEST r/m8,r8, used by the real image's startup stub.
            if isByteLogic {
                let source = byteRegisterValue(index: reg, hasREX: rex != 0, registers: registers)
                let destination: UInt8
                if mode == 0b11 {
                    destination = byteRegisterValue(index: rm, hasREX: rex != 0, registers: registers)
                } else {
                    guard let mapped = memoryState else { throw SandboxError.memoryNotMapped }
                    let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                       rmLow: rmLow, rex: rex, registers: registers,
                                                       programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    destination = try mapped.readUInt8(at: address)
                }
                let value = opcode == 0x32 ? (source ^ destination) : (destination & source)
                flags.carry = false
                flags.overflow = false
                flags.zero = value == 0
                flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
                flags.sign = (value & 0x80) != 0
                if opcode == 0x32 {
                    setByteRegisterValue(value, index: reg, hasREX: rex != 0, registers: &registers)
                }
                executed += 1
                continue
            }

            // XCHG r/m8,r8 and XCHG r/m16/32/64,r16/32/64.
            if opcode == 0x86 || opcode == 0x87 {
                if opcode == 0x86 {
                    if mode == 0b11 {
                        let a = byteRegisterValue(index: rm, hasREX: rex != 0, registers: registers)
                        let b = byteRegisterValue(index: reg, hasREX: rex != 0, registers: registers)
                        setByteRegisterValue(b, index: rm, hasREX: rex != 0, registers: &registers)
                        setByteRegisterValue(a, index: reg, hasREX: rex != 0, registers: &registers)
                    } else {
                        guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                        let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                           rmLow: rmLow, rex: rex, registers: registers,
                                                           programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                        let memoryValue = try mapped.readUInt8(at: address)
                        let registerValue = byteRegisterValue(index: reg, hasREX: rex != 0, registers: registers)
                        try mapped.writeUInt8(registerValue, at: address)
                        setByteRegisterValue(memoryValue, index: reg, hasREX: rex != 0, registers: &registers)
                        memoryState = mapped
                    }
                } else if mode == 0b11 {
                    let a = registers[rm]
                    let b = registers[reg]
                    if (rex & 0x08) != 0 {
                        registers[rm] = b
                        registers[reg] = a
                    } else if operand16 {
                        registers[rm] = (a & ~UInt64(0xFFFF)) | (b & 0xFFFF)
                        registers[reg] = (b & ~UInt64(0xFFFF)) | (a & 0xFFFF)
                    } else {
                        registers[rm] = UInt64(UInt32(truncatingIfNeeded: b))
                        registers[reg] = UInt64(UInt32(truncatingIfNeeded: a))
                    }
                } else {
                    guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                    let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                       rmLow: rmLow, rex: rex, registers: registers,
                                                       programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    if (rex & 0x08) != 0 {
                        let memoryValue = try mapped.readUInt64(at: address)
                        try mapped.writeUInt64(registers[reg], at: address)
                        registers[reg] = memoryValue
                    } else if operand16 {
                        let memoryValue = try mapped.readUInt16(at: address)
                        try mapped.writeUInt16(UInt16(truncatingIfNeeded: registers[reg]), at: address)
                        registers[reg] = (registers[reg] & ~UInt64(0xFFFF)) | UInt64(memoryValue)
                    } else {
                        let memoryValue = try mapped.readUInt32(at: address)
                        try mapped.writeUInt32(UInt32(truncatingIfNeeded: registers[reg]), at: address)
                        registers[reg] = UInt64(memoryValue)
                    }
                    memoryState = mapped
                }
                executed += 1
                continue
            }

            // MOV r/m8,r8 and MOV r8,r/m8, including legacy high-byte registers.
            if opcode == 0x88 || opcode == 0x8A {
                if mode == 0b11 {
                    let source = byteRegisterValue(index: reg, hasREX: rex != 0, registers: registers)
                    if opcode == 0x88 {
                        setByteRegisterValue(source, index: rm, hasREX: rex != 0, registers: &registers)
                    } else {
                        let value = byteRegisterValue(index: rm, hasREX: rex != 0, registers: registers)
                        setByteRegisterValue(value, index: reg, hasREX: rex != 0, registers: &registers)
                    }
                } else {
                    guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                    let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                       rmLow: rmLow, rex: rex, registers: registers,
                                                       programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    if opcode == 0x88 {
                        try mapped.writeUInt8(byteRegisterValue(index: reg, hasREX: rex != 0, registers: registers), at: address)
                    } else {
                        let value = try mapped.readUInt8(at: address)
                        setByteRegisterValue(value, index: reg, hasREX: rex != 0, registers: &registers)
                    }
                    memoryState = mapped
                }
                executed += 1
                continue
            }

            // MOVSXD r64, r/m32 sign-extends a 32-bit source into a 64-bit destination.
            if opcode == 0x63 && (rex & 0x08) != 0 {
                let source: UInt32
                if mode == 0b11 {
                    source = UInt32(truncatingIfNeeded: registers[rm])
                } else {
                    guard let mapped = memoryState else { throw SandboxError.memoryNotMapped }
                    let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                       rmLow: rmLow, rex: rex, registers: registers,
                                                       programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                    source = try mapped.readUInt32(at: address)
                }
                registers[reg] = UInt64(bitPattern: Int64(Int32(bitPattern: source)))
                executed += 1
                continue
            }

            // LEA computes an effective address without reading memory.
            if opcode == 0x8D {
                guard mode != 0b11 else { throw SandboxError.unsupportedAddressingMode }
                let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                   rmLow: rmLow, rex: rex, registers: registers, programBaseAddress: programBaseAddress,
                                                   segmentBase: 0, wrapping: true)
                registers[reg] = (rex & 0x08) != 0 ? address : UInt64(UInt32(truncatingIfNeeded: address))
                executed += 1
                continue
            }

            // MOV supports register operands and bounded base/index/scale/displacement forms.
            if mode != 0b11 && (opcode == 0x89 || opcode == 0x8B) {
                guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                   rmLow: rmLow, rex: rex, registers: registers, programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                if opcode == 0x89 {
                    if (rex & 0x08) != 0 {
                        try mapped.writeUInt64(registers[reg], at: address)
                    } else if operand16 {
                        try mapped.writeUInt16(UInt16(truncatingIfNeeded: registers[reg]), at: address)
                    } else {
                        try mapped.writeUInt32(UInt32(truncatingIfNeeded: registers[reg]), at: address)
                    }
                } else {
                    if (rex & 0x08) != 0 {
                        registers[reg] = try mapped.readUInt64(at: address)
                    } else if operand16 {
                        registers[reg] = (registers[reg] & ~UInt64(0xFFFF)) | UInt64(try mapped.readUInt16(at: address))
                    } else {
                        registers[reg] = UInt64(try mapped.readUInt32(at: address))
                    }
                }
                memoryState = mapped
                executed += 1
                continue
            }
            // Arithmetic/logical memory forms use the same bounded region as MOV.
            // 16-bit arithmetic memory operands are deliberately not implemented.
            if mode != 0b11 && isArithmetic {
                guard !operand16 else { throw SandboxError.unsupportedAddressingMode }
                guard var mapped = memoryState else { throw SandboxError.memoryNotMapped }
                let address = try effectiveAddress(bytes: bytes, ip: &ip, mod: mode,
                                                   rmLow: rmLow, rex: rex, registers: registers,
                                                   programBaseAddress: programBaseAddress, segmentBase: segmentBase)
                let width64 = (rex & 0x08) != 0
                let memoryValue = width64 ? try mapped.readUInt64(at: address)
                                          : UInt64(try mapped.readUInt32(at: address))
                let operation: UInt8
                switch opcode {
                case 0x01: operation = 0       // ADD r/m, reg
                case 0x11, 0x13: operation = 10 // ADC
                case 0x09: operation = 1       // OR r/m, reg
                case 0x21: operation = 4       // AND r/m, reg
                case 0x19, 0x1B: operation = 9 // SBB
                case 0x29: operation = 5       // SUB r/m, reg
                case 0x31: operation = 6       // XOR r/m, reg
                case 0x39, 0x3B: operation = 7 // CMP
                case 0x85: operation = 8       // TEST
                default: throw SandboxError.unsupportedInstruction("memory arithmetic opcode")
                }
                let registerIsDestination = opcode == 0x13 || opcode == 0x3B || opcode == 0x1B
                let lhs = registerIsDestination ? registers[reg] : memoryValue
                let rhs = registerIsDestination ? memoryValue : registers[reg]
                let outcome = try applyArithmetic(operation, lhs: lhs, rhs: rhs,
                                                  width64: width64, flags: &flags)
                if outcome.writes {
                    if opcode == 0x13 || opcode == 0x1B {
                        // ADC/SBB register-destination encodings read from memory
                        // but write the arithmetic result back to the ModRM.reg register.
                        registers[reg] = width64
                            ? outcome.value
                            : UInt64(UInt32(truncatingIfNeeded: outcome.value))
                    } else if width64 {
                        try mapped.writeUInt64(outcome.value, at: address)
                    } else {
                        try mapped.writeUInt32(UInt32(truncatingIfNeeded: outcome.value), at: address)
                    }
                }
                memoryState = mapped
                executed += 1
                continue
            }

            guard mode == 0b11 else { throw SandboxError.unsupportedAddressingMode }
            let left = registers[rm]
            let right = registers[reg]

            switch opcode {
            case 0x89:
                if (rex & 0x08) != 0 { registers[rm] = right }
                else if operand16 { registers[rm] = (left & ~UInt64(0xFFFF)) | (right & 0xFFFF) }
                else { registers[rm] = UInt64(UInt32(truncatingIfNeeded: right)) }
            case 0x8B:
                if (rex & 0x08) != 0 { registers[reg] = left }
                else if operand16 { registers[reg] = (right & ~UInt64(0xFFFF)) | (left & 0xFFFF) }
                else { registers[reg] = UInt64(UInt32(truncatingIfNeeded: left)) }
            default:
                let operation: UInt8
                let lhs: UInt64
                let rhs: UInt64
                switch opcode {
                case 0x01: operation = 0; lhs = left; rhs = right
                case 0x11: operation = 10; lhs = left; rhs = right
                case 0x13: operation = 10; lhs = right; rhs = left
                case 0x09: operation = 1; lhs = left; rhs = right
                case 0x21: operation = 4; lhs = left; rhs = right
                case 0x19: operation = 9; lhs = left; rhs = right
                case 0x1B: operation = 9; lhs = right; rhs = left
                case 0x29: operation = 5; lhs = left; rhs = right
                case 0x31: operation = 6; lhs = left; rhs = right
                case 0x39: operation = 7; lhs = left; rhs = right
                case 0x3B: operation = 7; lhs = right; rhs = left
                case 0x85: operation = 8; lhs = left; rhs = right
                default: throw SandboxError.unsupportedInstruction(String(format: "0x%02X", opcode))
                }
                let outcome = try applyArithmetic(operation, lhs: lhs, rhs: rhs,
                                                  width64: (rex & 0x08) != 0, flags: &flags)
                if outcome.writes {
                    let destination = (opcode == 0x13 || opcode == 0x3B || opcode == 0x1B) ? reg : rm
                    registers[destination] = outcome.value
                }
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
            ("Startup byte XOR + TEST + SETE", [0x48,0xBF,0x7F,0,0,0,0,0,0,0, 0x40,0x32,0xFF, 0x40,0x84,0xFF, 0x0F,0x94,0xC0, 0xC3], .rax, 1),
            ("Signed IMUL", [0x48,0xB8,0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0x48,0xBB,3,0,0,0,0,0,0,0, 0x48,0x0F,0xAF,0xC3,0xC3], .rax, UInt64.max - 5),
            ("IMUL immediate", [0x48,0xC7,0xC0,0xFE,0xFF,0xFF,0xFF,0x48,0x6B,0xC0,0x03,0xC3], .rax, UInt64.max - 5),
            ("MOVZX register source", [0x48,0xB8,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11, 0x0F,0xB6,0xCC,0xC3], .rcx, 0x77),
            ("Register-to-register MOV", [0x48,0xB8,42,0,0,0,0,0,0,0, 0x48,0x89,0xC3,0xC3], .rbx, 42),
            // CMP RAX,RBX; JZ +2; MOV RAX,1; RET; MOV RAX,2; RET
            ("CMP + conditional branch", [0x48,0xB8,9,0,0,0,0,0,0,0, 0x48,0xBB,9,0,0,0,0,0,0,0, 0x48,0x39,0xD8,0x74,0x0B, 0x48,0xB8,1,0,0,0,0,0,0,0,0xC3, 0x48,0xB8,2,0,0,0,0,0,0,0,0xC3], .rax, 2),
            ("PUSH + POP register", [0x48,0xB8,42,0,0,0,0,0,0,0, 0x50,0x48,0xB8,0,0,0,0,0,0,0,0, 0x58,0xC3], .rax, 42),
            ("C7 sign-extended MOV", [0x48,0xC7,0xC0,0xFF,0xFF,0xFF,0xFF,0xC3], .rax, UInt64.max),
            ("32-bit arithmetic", [0xC7,0xC0,0xFF,0xFF,0xFF,0x7F,0x83,0xC0,0x01,0xC3], .rax, 0x80000000),
            ("Near conditional branch", [0x48,0xB8,9,0,0,0,0,0,0,0,0x48,0xBB,9,0,0,0,0,0,0,0,0x48,0x39,0xD8,0x0F,0x84,0x0B,0,0,0,0x48,0xB8,1,0,0,0,0,0,0,0,0xC3,0x48,0xB8,2,0,0,0,0,0,0,0,0xC3], .rax, 2),
            ("SHL register", [0x48,0xB8,3,0,0,0,0,0,0,0,0x48,0xC1,0xE0,2,0xC3], .rax, 12),
            ("INC/DEC register", [0xC7,0xC0,0xFF,0xFF,0xFF,0x7F,0xFF,0xC0,0xFF,0xC8,0xC3], .rax, 0x7FFFFFFF),
            ("Accumulator XCHG", [0xB8,5,0,0,0,0xB9,9,0,0,0,0x91,0xC3], .rax, 9),
            ("SETE byte register", [0xB8,0,0,0,0,0xBB,0,0,0,0,0x39,0xD8,0x0F,0x94,0xC0,0xC3], .rax, 1),
            ("CMOVE register", [0xB8,5,0,0,0,0xBB,5,0,0,0,0x39,0xD8,0x0F,0x44,0xCB,0xC3], .rcx, 5),
            ("NEG register", [0x48,0xC7,0xC0,1,0,0,0,0x48,0xF7,0xD8,0xC3], .rax, UInt64.max),
            ("NEG byte register", [0xB8,1,0,0,0,0xF6,0xD8,0xC3], .rax, 0xFF),
            ("INC/DEC byte register", [0xB8,0x7F,0,0,0,0xFE,0xC0,0xFE,0xC8,0xC3], .rax, 0x7F),
            ("PUSH immediate", [0x6A,0xFF,0x58,0xC3], .rax, UInt64.max),
            ("RIP-relative LEA", [0x48,0x8D,0x05,0x09,0,0,0,0xC3], .rax, 0x40010),
            ("Nested CALL/RET", [0xE8,0x01,0,0,0,0xC3,0xE8,0x01,0,0,0,0xC3,0x48,0xB8,0x2A,0,0,0,0,0,0,0,0xC3], .rax, 42),
            ("Indirect CALL", [0x48,0xB8,0x10,0x00,0x04,0,0,0,0,0,0xFF,0xD0,0xC3,0x90,0x90,0x90,0xB8,0x2A,0,0,0,0xC3], .rax, 42),
            ("Indirect JMP", [0x48,0xB8,0x0C,0x00,0x04,0,0,0,0,0,0xFF,0xE0,0xB8,0x2A,0,0,0,0xC3], .rax, 42)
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

    private static func byteRegisterValue(index: Int, hasREX: Bool, registers: [UInt64]) -> UInt8 {
        if !hasREX && index >= 4 && index <= 7 {
            return UInt8(truncatingIfNeeded: registers[index - 4] >> 8)
        }
        return UInt8(truncatingIfNeeded: registers[index])
    }

    private static func setByteRegisterValue(
        _ value: UInt8, index: Int, hasREX: Bool, registers: inout [UInt64]
    ) {
        if !hasREX && index >= 4 && index <= 7 {
            let target = index - 4
            registers[target] = (registers[target] & ~UInt64(0xFF00)) | (UInt64(value) << 8)
        } else {
            registers[index] = (registers[index] & ~UInt64(0xFF)) | UInt64(value)
        }
    }

    private static func applyArithmetic(
        _ operation: UInt8, lhs: UInt64, rhs: UInt64, width64: Bool,
        flags: inout Flags
    ) throws -> (value: UInt64, writes: Bool) {
        if width64 {
            switch operation {
            case 0:
                let (value, carry) = lhs.addingReportingOverflow(rhs)
                flags.carry = carry
                flags.overflow = ((~(lhs ^ rhs) & (lhs ^ value)) >> 63) != 0
                flags.zero = value == 0
                flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
                flags.sign = (value >> 63) != 0
                return (value, true)
            case 1, 4, 6, 8:
                let value: UInt64
                switch operation {
                case 1: value = lhs | rhs
                case 4, 8: value = lhs & rhs
                default: value = lhs ^ rhs
                }
                flags.carry = false
                flags.overflow = false
                flags.zero = value == 0
                flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
                flags.sign = (value >> 63) != 0
                return (value, operation != 8)
            case 5, 7:
                let (value, borrow) = lhs.subtractingReportingOverflow(rhs)
                flags.carry = borrow
                flags.overflow = (((lhs ^ rhs) & (lhs ^ value)) >> 63) != 0
                flags.zero = value == 0
                flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
                flags.sign = (value >> 63) != 0
                return (value, operation == 5)
            case 10:
                let carryIn: UInt64 = flags.carry ? 1 : 0
                let (partial, carry1) = lhs.addingReportingOverflow(rhs)
                let (value, carry2) = partial.addingReportingOverflow(carryIn)
                flags.carry = carry1 || carry2
                flags.overflow = ((~(lhs ^ rhs) & (lhs ^ value)) >> 63) != 0
                flags.zero = value == 0
                flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
                flags.sign = (value >> 63) != 0
                return (value, true)
            case 9:
                let borrowIn: UInt64 = flags.carry ? 1 : 0
                let (first, borrow1) = lhs.subtractingReportingOverflow(rhs)
                let (value, borrow2) = first.subtractingReportingOverflow(borrowIn)
                flags.carry = borrow1 || borrow2
                flags.overflow = (((lhs ^ rhs) & (lhs ^ value)) >> 63) != 0
                flags.zero = value == 0
                flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
                flags.sign = (value >> 63) != 0
                return (value, true)
            default:
                throw SandboxError.unsupportedInstruction("arithmetic operation \(operation)")
            }
        }

        let a = UInt32(truncatingIfNeeded: lhs)
        let b = UInt32(truncatingIfNeeded: rhs)
        switch operation {
        case 0:
            let (value, carry) = a.addingReportingOverflow(b)
            flags.carry = carry
            flags.overflow = ((~(a ^ b) & (a ^ value)) >> 31) != 0
            flags.zero = value == 0
            flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
            flags.sign = (value >> 31) != 0
            return (UInt64(value), true)
        case 1, 4, 6, 8:
            let value: UInt32
            switch operation {
            case 1: value = a | b
            case 4, 8: value = a & b
            default: value = a ^ b
            }
            flags.carry = false
            flags.overflow = false
            flags.zero = value == 0
            flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
            flags.sign = (value >> 31) != 0
            return (UInt64(value), operation != 8)
        case 5, 7:
            let (value, borrow) = a.subtractingReportingOverflow(b)
            flags.carry = borrow
            flags.overflow = (((a ^ b) & (a ^ value)) >> 31) != 0
            flags.zero = value == 0
            flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
            flags.sign = (value >> 31) != 0
            return (UInt64(value), operation == 5)
        case 10:
            let carryIn: UInt32 = flags.carry ? 1 : 0
            let (partial, carry1) = a.addingReportingOverflow(b)
            let (value, carry2) = partial.addingReportingOverflow(carryIn)
            flags.carry = carry1 || carry2
            flags.overflow = ((~(a ^ b) & (a ^ value)) >> 31) != 0
            flags.zero = value == 0
            flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
            flags.sign = (value >> 31) != 0
            return (UInt64(value), true)
        case 9:
            let borrowIn: UInt32 = flags.carry ? 1 : 0
            let (first, borrow1) = a.subtractingReportingOverflow(b)
            let (value, borrow2) = first.subtractingReportingOverflow(borrowIn)
            flags.carry = borrow1 || borrow2
            flags.overflow = (((a ^ b) & (a ^ value)) >> 31) != 0
            flags.zero = value == 0
            flags.parity = UInt8(truncatingIfNeeded: value).nonzeroBitCount % 2 == 0
            flags.sign = (value >> 31) != 0
            return (UInt64(value), true)
        default:
            throw SandboxError.unsupportedInstruction("arithmetic operation \(operation)")
        }
    }

    private static func condition(for code: UInt8, flags: Flags) -> Bool? {
        switch code {
        case 0x0: return flags.overflow
        case 0x1: return !flags.overflow
        case 0x2: return flags.carry
        case 0x3: return !flags.carry
        case 0x4: return flags.zero
        case 0x5: return !flags.zero
        case 0x6: return flags.carry || flags.zero
        case 0x7: return !flags.carry && !flags.zero
        case 0x8: return flags.sign
        case 0x9: return !flags.sign
        case 0xA: return flags.parity
        case 0xB: return !flags.parity
        case 0xC: return flags.sign != flags.overflow
        case 0xD: return flags.sign == flags.overflow
        case 0xE: return flags.zero || (flags.sign != flags.overflow)
        case 0xF: return !flags.zero && (flags.sign == flags.overflow)
        default: return nil
        }
    }

    private static func branch(to target: Int64, bytesCount: Int, ip: inout Int) throws {
        guard target >= 0 && target < Int64(bytesCount) else { throw SandboxError.invalidBranchTarget }
        ip = Int(target)
    }

    private struct CPUIDValues {
        let eax: UInt32
        let ebx: UInt32
        let ecx: UInt32
        let edx: UInt32
    }

    /// A conservative, deterministic AMD-like guest CPU profile. It intentionally
    /// withholds SIMD/AVX feature bits because those instruction families are not emulated.
    private static func cpuid(leaf: UInt32, subleaf: UInt32) -> CPUIDValues {
        switch leaf {
        case 0:
            return CPUIDValues(eax: 7, ebx: 0x6874_7541, ecx: 0x444D_4163, edx: 0x6974_6E65) // AuthenticAMD
        case 1:
            return CPUIDValues(
                eax: 0x0080_0F12,
                ebx: 0,
                ecx: 0,
                edx: (1 << 4) | (1 << 15)
            )
        case 7 where subleaf == 0:
            return CPUIDValues(eax: 0, ebx: 0, ecx: 0, edx: 0)
        case 0x8000_0000:
            return CPUIDValues(eax: 0x8000_0008, ebx: 0, ecx: 0, edx: 0)
        case 0x8000_0001:
            return CPUIDValues(eax: 0, ebx: 0, ecx: 0, edx: (1 << 29))
        case 0x8000_0007:
            return CPUIDValues(eax: 0, ebx: 0, ecx: 0, edx: 1 << 8)
        case 0x8000_0008:
            return CPUIDValues(eax: 0x3030, ebx: 0, ecx: 0, edx: 0)
        default:
            return CPUIDValues(eax: 0, ebx: 0, ecx: 0, edx: 0)
        }
    }

    private static func effectiveAddress(
        bytes: [UInt8], ip: inout Int, mod: UInt8, rmLow: Int,
        rex: UInt8, registers: [UInt64], programBaseAddress: UInt64,
        segmentBase: UInt64 = 0, wrapping: Bool = false
    ) throws -> UInt64 {
        var base: UInt64 = 0
        var indexValue: UInt64 = 0
        var scale = 1
        var displacement: Int64 = 0

        if rmLow == 4 {
            let sib = try readByte(bytes, at: &ip)
            scale = 1 << Int(sib >> 6)
            let indexLow = Int((sib >> 3) & 7)
            let baseLow = Int(sib & 7)
            if indexLow != 4 || (rex & 0x02) != 0 {
                let indexRegister = indexLow + ((rex & 0x02) == 0 ? 0 : 8)
                indexValue = registers[indexRegister]
            }
            if !(mod == 0 && baseLow == 5) {
                let baseRegister = baseLow + ((rex & 0x01) == 0 ? 0 : 8)
                base = registers[baseRegister]
            } else {
                displacement = Int64(bitPattern: UInt64(bitPattern: Int64(Int32(bitPattern: try readUInt32(bytes, at: &ip)))))
            }
        } else if mod == 0 && rmLow == 5 {
            // RIP-relative disp32 is based on the address after the displacement.
            let displacement = Int64(Int32(bitPattern: try readUInt32(bytes, at: &ip)))
            let (nextRIP, ripOverflow) = programBaseAddress.addingReportingOverflow(UInt64(ip))
            guard !ripOverflow else { throw SandboxError.effectiveAddressOverflow }
            if displacement >= 0 {
                let (address, overflow) = nextRIP.addingReportingOverflow(UInt64(displacement))
                guard !overflow else { throw SandboxError.effectiveAddressOverflow }
                base = address
            } else {
                let (address, underflow) = nextRIP.subtractingReportingOverflow(UInt64(-displacement))
                guard !underflow else { throw SandboxError.effectiveAddressOverflow }
                base = address
            }
        } else {
            let baseRegister = rmLow + ((rex & 0x01) == 0 ? 0 : 8)
            base = registers[baseRegister]
        }

        if mod == 1 {
            displacement += Int64(Int8(bitPattern: try readByte(bytes, at: &ip)))
        } else if mod == 2 {
            displacement += Int64(Int32(bitPattern: try readUInt32(bytes, at: &ip)))
        }

        if wrapping {
            // LEA is plain modular arithmetic on x86-64: it never accesses memory, so
            // results such as 0 - 2 wrap instead of being rejected as bad addresses.
            return base &+ indexValue &* UInt64(scale) &+ UInt64(bitPattern: displacement) &+ segmentBase
        }

        let (scaledIndex, multiplyOverflow) = indexValue.multipliedReportingOverflow(by: UInt64(scale))
        guard !multiplyOverflow else { throw SandboxError.effectiveAddressOverflow }
        let (withIndex, indexOverflow) = base.addingReportingOverflow(scaledIndex)
        guard !indexOverflow else { throw SandboxError.effectiveAddressOverflow }
        let displacedAddress: UInt64
        if displacement >= 0 {
            let (result, overflow) = withIndex.addingReportingOverflow(UInt64(displacement))
            guard !overflow else { throw SandboxError.effectiveAddressOverflow }
            displacedAddress = result
        } else {
            let magnitude = UInt64(-displacement)
            let (result, underflow) = withIndex.subtractingReportingOverflow(magnitude)
            guard !underflow else { throw SandboxError.effectiveAddressOverflow }
            displacedAddress = result
        }
        let (segmentedAddress, segmentOverflow) = displacedAddress.addingReportingOverflow(segmentBase)
        guard !segmentOverflow else { throw SandboxError.effectiveAddressOverflow }
        return segmentedAddress
    }

    private static func readByte(_ bytes: [UInt8], at index: inout Int) throws -> UInt8 {
        guard index < bytes.count else { throw SandboxError.truncatedInstruction }
        defer { index += 1 }
        return bytes[index]
    }

    private static func readUInt16(_ bytes: [UInt8], at index: inout Int) throws -> UInt16 {
        guard index <= bytes.count && bytes.count - index >= 2 else {
            throw SandboxError.truncatedInstruction
        }
        let value = UInt16(bytes[index]) | (UInt16(bytes[index + 1]) << 8)
        index += 2
        return value
    }

    private static func readUInt32(_ bytes: [UInt8], at index: inout Int) throws -> UInt32 {
        guard index <= bytes.count && bytes.count - index >= 4 else { throw SandboxError.truncatedInstruction }
        var value: UInt32 = 0
        for shift in 0..<4 { value |= UInt32(bytes[index + shift]) << (shift * 8) }
        index += 4
        return value
    }

    private static func readUInt64(_ bytes: [UInt8], at index: inout Int) throws -> UInt64 {
        guard index <= bytes.count && bytes.count - index >= 8 else { throw SandboxError.truncatedInstruction }
        var value: UInt64 = 0
        for shift in 0..<8 { value |= UInt64(bytes[index + shift]) << (shift * 8) }
        index += 8
        return value
    }
}


/// Fixed-size synthetic memory region; not a process address space or PE mapper.
struct X64VirtualMemory: X64MemoryAccess, Sendable {
    enum Access: Equatable, Sendable { case readOnly, readWrite }
    enum MemoryError: LocalizedError {
        case invalidSize, regionTooLarge, addressOutOfRange, writeDenied
        var errorDescription: String? {
            switch self {
            case .invalidSize: return "Virtual memory size must be greater than zero."
            case .regionTooLarge: return "Virtual memory region exceeds the 1 MiB safety limit."
            case .addressOutOfRange: return "Memory access is outside the mapped synthetic region."
            case .writeDenied: return "The synthetic memory region is read-only."
            }
        }
    }

    static let maximumRegionBytes = 1_048_576
    let baseAddress: UInt64
    let access: Access
    private var storage: [UInt8]

    init(baseAddress: UInt64 = 0x1_0000, size: Int, access: Access = .readWrite) throws {
        guard size > 0 else { throw MemoryError.invalidSize }
        guard size <= Self.maximumRegionBytes else { throw MemoryError.regionTooLarge }
        guard UInt64(size) <= UInt64.max - baseAddress else { throw MemoryError.addressOutOfRange }
        self.baseAddress = baseAddress
        self.access = access
        self.storage = Array(repeating: 0, count: size)
    }

    var size: Int { storage.count }

    func read(at address: UInt64, count: Int) throws -> [UInt8] {
        let range = try checkedRange(address: address, count: count)
        return Array(storage[range])
    }

    mutating func write(_ bytes: [UInt8], at address: UInt64) throws {
        guard access == .readWrite else { throw MemoryError.writeDenied }
        let range = try checkedRange(address: address, count: bytes.count)
        storage.replaceSubrange(range, with: bytes)
    }

    mutating func writeUInt8(_ value: UInt8, at address: UInt64) throws {
        try write([value], at: address)
    }

    func readUInt8(at address: UInt64) throws -> UInt8 {
        try read(at: address, count: 1)[0]
    }

    func readUInt16(at address: UInt64) throws -> UInt16 {
        let bytes = try read(at: address, count: 2)
        return UInt16(bytes[0]) | (UInt16(bytes[1]) << 8)
    }

    mutating func writeUInt16(_ value: UInt16, at address: UInt64) throws {
        try write([UInt8(truncatingIfNeeded: value), UInt8(truncatingIfNeeded: value >> 8)], at: address)
    }

    func readUInt32(at address: UInt64) throws -> UInt32 {
        let bytes = try read(at: address, count: 4)
        return bytes.enumerated().reduce(UInt32.zero) { value, item in
            value | (UInt32(item.element) << (item.offset * 8))
        }
    }

    mutating func writeUInt32(_ value: UInt32, at address: UInt64) throws {
        let bytes = (0..<4).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
        try write(bytes, at: address)
    }

    func readUInt64(at address: UInt64) throws -> UInt64 {
        let bytes = try read(at: address, count: 8)
        return bytes.enumerated().reduce(UInt64.zero) { value, item in
            value | (UInt64(item.element) << (item.offset * 8))
        }
    }

    mutating func writeUInt64(_ value: UInt64, at address: UInt64) throws {
        let bytes = (0..<8).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
        try write(bytes, at: address)
    }

    private func checkedRange(address: UInt64, count: Int) throws -> Range<Int> {
        guard count >= 0, address >= baseAddress else { throw MemoryError.addressOutOfRange }
        let delta = address - baseAddress
        guard delta <= UInt64(storage.count) else { throw MemoryError.addressOutOfRange }
        let offset = Int(delta)
        guard count <= storage.count - offset else { throw MemoryError.addressOutOfRange }
        return offset..<(offset + count)
    }
}

/// Bounded guest-only heap for early XMemAlloc compatibility. This is not an Xbox physical-memory
/// partition: allocations are isolated guest address ranges backed by ordinary host byte arrays.
struct X64GuestHeap: Sendable {
    static let baseAddress: UInt64 = 0x0000_7FFD_0000_0000
    static let maximumAllocationBytes = X64VirtualMemory.maximumRegionBytes
    static let maximumTotalBytes = 64 * 1_024 * 1_024

    private(set) var regions: [X64VirtualMemory] = []
    private(set) var nextAddress = baseAddress
    private(set) var allocatedBytes = 0
    private(set) var allocationAttributes: [UInt64: UInt64] = [:]

    mutating func allocate(size: Int, alignment: Int = 16, attributes: UInt64 = 0) throws -> UInt64? {
        guard size > 0, size <= Self.maximumAllocationBytes,
              alignment > 0, alignment <= 65_536,
              (alignment & (alignment - 1)) == 0,
              size <= Self.maximumTotalBytes - allocatedBytes else {
            return nil
        }
        let mask = UInt64(alignment - 1)
        let (adjusted, alignOverflow) = nextAddress.addingReportingOverflow(mask)
        guard !alignOverflow else { return nil }
        let address = adjusted & ~mask
        let (end, endOverflow) = address.addingReportingOverflow(UInt64(size))
        let (next, gapOverflow) = end.addingReportingOverflow(0x1000)
        guard !endOverflow, !gapOverflow else { return nil }
        let region = try X64VirtualMemory(baseAddress: address, size: size)
        regions.append(region)
        allocationAttributes[address] = attributes
        allocatedBytes += size
        nextAddress = next
        return address
    }

    func read(at address: UInt64, count: Int) throws -> [UInt8] {
        guard let region = regions.first(where: {
            containsRange(base: $0.baseAddress, size: $0.size, address: address, count: count)
        }) else {
            throw X64VirtualMemory.MemoryError.addressOutOfRange
        }
        return try region.read(at: address, count: count)
    }

    mutating func write(_ bytes: [UInt8], at address: UInt64) throws {
        guard let index = regions.firstIndex(where: {
            containsRange(base: $0.baseAddress, size: $0.size, address: address, count: bytes.count)
        }) else {
            throw X64VirtualMemory.MemoryError.addressOutOfRange
        }
        var region = regions[index]
        try region.write(bytes, at: address)
        regions[index] = region
    }

    func contains(address: UInt64, count: Int) -> Bool {
        regions.contains {
            containsRange(base: $0.baseAddress, size: $0.size, address: address, count: count)
        }
    }

    mutating func deallocate(address: UInt64, attributes: UInt64 = 0) -> Bool {
        guard allocationAttributes[address] == attributes,
              let index = regions.firstIndex(where: { $0.baseAddress == address }) else {
            return false
        }
        allocatedBytes -= regions[index].size
        regions.remove(at: index)
        allocationAttributes.removeValue(forKey: address)
        return true
    }

    private func containsRange(base: UInt64, size: Int, address: UInt64, count: Int) -> Bool {
        guard count >= 0, size >= 0, address >= base else { return false }
        let (end, overflow) = address.addingReportingOverflow(UInt64(count))
        let (limit, limitOverflow) = base.addingReportingOverflow(UInt64(size))
        return !overflow && !limitOverflow && end <= limit
    }
}

struct SelfTest: Identifiable {
    let name: String
    let passed: Bool
    let detail: String
    var id: String { name }
}

// MARK: - Guest C runtime data

/// Fixed guest addresses for C runtime data that programs import as variables
/// (for example msvcrt `_fmode` or the `__iob_func` stdio table), plus small
/// adapter-owned buffers. The process memory model maps this page read/write.
enum X64GuestRuntimeData {
    static let baseAddress: UInt64 = 0x0000_7FFE_5000_0000
    static let size = 4_096
    /// msvcrt FILE array: stdin, stdout, stderr, 0x30 bytes each.
    static let iobAddress: UInt64 = baseAddress
    static let fileStructureSize: UInt64 = 0x30
    static let stdinAddress = iobAddress
    static let stdoutAddress = iobAddress + fileStructureSize
    static let stderrAddress = iobAddress + 2 * fileStructureSize
    static let fmodeAddress: UInt64 = baseAddress + 0x100
    static let commodeAddress: UInt64 = baseAddress + 0x108
    /// `__initenv` is a `char**` variable that points at an empty, null-terminated environment.
    static let initenvAddress: UInt64 = baseAddress + 0x110
    static let environmentArrayAddress: UInt64 = baseAddress + 0x120
    static let lconvAddress: UInt64 = baseAddress + 0x200
    static let decimalPointAddress: UInt64 = baseAddress + 0x280
    static let emptyStringAddress: UInt64 = baseAddress + 0x282
    static let strerrorBufferAddress: UInt64 = baseAddress + 0x300
    static let strerrorBufferSize = 256

    /// Guest addresses for imports that are data rather than functions.
    static func dataImportAddress(module: String, symbol: String) -> UInt64? {
        switch "\(module.lowercased())!\(symbol)" {
        case "msvcrt.dll!_fmode": return fmodeAddress
        case "msvcrt.dll!_commode": return commodeAddress
        case "msvcrt.dll!__initenv": return initenvAddress
        default: return nil
        }
    }

    /// Initial contents written into the runtime data page.
    static func initialize(_ memory: inout X64VirtualMemory) throws {
        try memory.writeUInt64(environmentArrayAddress, at: initenvAddress)
        try memory.writeUInt64(0, at: environmentArrayAddress)
        // struct lconv: decimal_point, thousands_sep, grouping are the first three pointers.
        try memory.writeUInt64(decimalPointAddress, at: lconvAddress)
        try memory.writeUInt64(emptyStringAddress, at: lconvAddress + 8)
        try memory.writeUInt64(emptyStringAddress, at: lconvAddress + 16)
        try memory.write([0x2E, 0x00, 0x00], at: decimalPointAddress)
    }
}

// MARK: - Guest C runtime adapters

/// Host-side implementations of a small msvcrt/kernel32 subset for single-threaded
/// guest programs. Output goes to the captured guest console; nothing touches host files.
/// Known limits: one guest thread (locks are no-ops), exit() does not run atexit callbacks,
/// and printf rejects %n and wide-character conversions.
extension X64GuestImportDispatcher {
    static let maximumGuestStringBytes = 1_048_576
    static let maximumGuestCopyBytes = 16_777_216

    /// Win64 integer argument `index` at adapter entry. Calls through an IAT slot do not
    /// push a return address before the adapter runs; tail jumps through a thunk do.
    func win64Argument(
        _ index: Int, isCall: Bool, registers: [UInt64], memory: any X64MemoryAccess
    ) throws -> UInt64 {
        switch index {
        case 0: return registers[X64Sandbox.Register.rcx.rawValue]
        case 1: return registers[X64Sandbox.Register.rdx.rawValue]
        case 2: return registers[X64Sandbox.Register.r8.rawValue]
        case 3: return registers[X64Sandbox.Register.r9.rawValue]
        default:
            let offset = UInt64(index * 8 + (isCall ? 0 : 8))
            let (address, overflow) = registers[X64Sandbox.Register.rsp.rawValue].addingReportingOverflow(offset)
            guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
            return try memory.readUInt64(at: address)
        }
    }

    static func guestAddress(_ base: UInt64, plus offset: Int) throws -> UInt64 {
        let (address, overflow) = base.addingReportingOverflow(UInt64(offset))
        guard !overflow else { throw X64Sandbox.SandboxError.effectiveAddressOverflow }
        return address
    }

    static func readCString(at address: UInt64, memory: any X64MemoryAccess, limit: Int? = nil) throws -> [UInt8] {
        var bytes: [UInt8] = []
        let cap = limit ?? maximumGuestStringBytes
        while bytes.count < cap {
            let byte = try memory.readUInt8(at: guestAddress(address, plus: bytes.count))
            if byte == 0 { return bytes }
            bytes.append(byte)
        }
        if limit != nil { return bytes }
        throw X64Sandbox.SandboxError.guestProcessTerminated("A guest string exceeded \(cap) bytes without a terminator.")
    }

    static func readBytes(at address: UInt64, count: Int, memory: any X64MemoryAccess) throws -> [UInt8] {
        guard count >= 0, count <= maximumGuestCopyBytes else {
            throw X64Sandbox.SandboxError.guestProcessTerminated("A guest memory operation exceeded \(maximumGuestCopyBytes) bytes.")
        }
        return try (0..<count).map { try memory.readUInt8(at: guestAddress(address, plus: $0)) }
    }

    static func writeBytes(_ bytes: [UInt8], at address: UInt64, memory: inout any X64MemoryAccess) throws {
        for (offset, byte) in bytes.enumerated() {
            try memory.writeUInt8(byte, at: guestAddress(address, plus: offset))
        }
    }

    /// Appends bytes to stdout/stderr. Returns false for any other stream.
    func writeToStream(_ stream: UInt64, _ bytes: [UInt8]) -> Bool {
        guard stream == X64GuestRuntimeData.stdoutAddress || stream == X64GuestRuntimeData.stderrAddress else {
            return false
        }
        appendConsoleOutput(bytes)
        return true
    }

    func appendConsoleOutput(_ bytes: [UInt8]) {
        let room = X64GuestImportState.maximumConsoleOutputBytes - state.consoleOutput.count
        if bytes.count > room {
            state.consoleOutput.append(contentsOf: bytes.prefix(max(0, room)))
            state.consoleOutputTruncated = true
        } else {
            state.consoleOutput.append(contentsOf: bytes)
        }
    }

    mutating func invokeCRuntime(
        _ stub: X64GuestImportStub,
        isCall: Bool,
        registers: inout [UInt64],
        memory: inout (any X64MemoryAccess)?
    ) throws -> X64ImportDispatchOutcome? {
        guard var guestMemory = memory else { throw X64Sandbox.SandboxError.memoryNotMapped }
        defer { memory = guestMemory }
        let snapshot = registers
        func arg(_ index: Int) throws -> UInt64 {
            try win64Argument(index, isCall: isCall, registers: snapshot, memory: guestMemory)
        }
        func returnValue(_ value: UInt64) { registers[X64Sandbox.Register.rax.rawValue] = value }
        func returnInt(_ value: Int) { returnValue(UInt64(bitPattern: Int64(value))) }
        func exitGuest(_ code: UInt32) -> X64ImportDispatchOutcome {
            state.exitCode = code
            registers[X64Sandbox.Register.rcx.rawValue] = UInt64(code)
            return .exitProcess
        }

        switch stub {
        case .initializeCriticalSection, .deleteCriticalSection, .enterCriticalSection, .leaveCriticalSection,
             .crtLock, .crtUnlock, .sleep:
            // One guest thread: there is no contention, so locks and Sleep complete immediately.
            returnValue(0)
        case .getLastError:
            returnValue(UInt64(state.lastError))
        case .tlsGetValue:
            // No dynamic TLS slots are allocated yet; every slot reads as empty.
            state.lastError = 0
            returnValue(0)
        case .getMainArgs:
            // __getmainargs(int *argc, char ***argv, char ***env, int wildcard, _startupinfo *info)
            let argc = try guestMemory.readUInt32(at: environment.argcVariableAddress)
            let argv = try guestMemory.readUInt64(at: environment.argvPointerVariableAddress)
            try guestMemory.writeUInt32(argc, at: try arg(0))
            try guestMemory.writeUInt64(argv, at: try arg(1))
            try guestMemory.writeUInt64(X64GuestRuntimeData.environmentArrayAddress, at: try arg(2))
            returnValue(0)
        case .iobFunc:
            returnValue(X64GuestRuntimeData.iobAddress)
        case .onExit:
            state.onExitCallbacks.append(try arg(0))
            returnValue(try arg(0)) // _onexit returns the registered function on success.
        case .exitCRT:
            return exitGuest(UInt32(truncatingIfNeeded: try arg(0)))
        case .cExit:
            returnValue(0)
        case .amsgExit:
            return exitGuest(255)
        case .abort:
            return exitGuest(3)
        case .malloc, .calloc:
            var size = try arg(0)
            if stub == .calloc {
                let (total, overflow) = size.multipliedReportingOverflow(by: try arg(1))
                guard !overflow else { returnValue(0); break }
                size = total
            }
            // Heap regions start zero-filled, which also satisfies calloc.
            guard size <= UInt64(X64GuestHeap.maximumAllocationBytes) else { returnValue(0); break }
            let pointer = try guestMemory.allocateGuestMemory(size: Int(max(size, 1)), alignment: 16, attributes: 0)
            returnValue(pointer ?? 0)
        case .free:
            let pointer = try arg(0)
            if pointer != 0 {
                guard try guestMemory.freeGuestMemory(address: pointer, attributes: 0) else {
                    throw X64Sandbox.SandboxError.guestProcessTerminated(
                        "free() was called with 0x\(String(pointer, radix: 16)), which is not a live heap allocation."
                    )
                }
            }
        case .memcpy, .memmove:
            let destination = try arg(0)
            let bytes = try Self.readBytes(at: try arg(1), count: Int(clamping: try arg(2)), memory: guestMemory)
            try Self.writeBytes(bytes, at: destination, memory: &guestMemory)
            returnValue(destination)
        case .memset:
            let destination = try arg(0)
            let count = Int(clamping: try arg(2))
            guard count <= Self.maximumGuestCopyBytes else {
                throw X64Sandbox.SandboxError.guestProcessTerminated("memset exceeded \(Self.maximumGuestCopyBytes) bytes.")
            }
            try Self.writeBytes(Array(repeating: UInt8(truncatingIfNeeded: try arg(1)), count: count),
                                at: destination, memory: &guestMemory)
            returnValue(destination)
        case .memcmp:
            let count = Int(clamping: try arg(2))
            let left = try Self.readBytes(at: try arg(0), count: count, memory: guestMemory)
            let right = try Self.readBytes(at: try arg(1), count: count, memory: guestMemory)
            returnInt(Self.compare(left, right))
        case .strlen:
            returnInt(try Self.readCString(at: try arg(0), memory: guestMemory).count)
        case .strcmp:
            returnInt(Self.compare(try Self.readCString(at: try arg(0), memory: guestMemory),
                                   try Self.readCString(at: try arg(1), memory: guestMemory)))
        case .strncmp:
            let limit = Int(clamping: try arg(2))
            returnInt(Self.compare(try Self.readCString(at: try arg(0), memory: guestMemory, limit: limit),
                                   try Self.readCString(at: try arg(1), memory: guestMemory, limit: limit)))
        case .strcpy:
            let destination = try arg(0)
            try Self.writeBytes(try Self.readCString(at: try arg(1), memory: guestMemory) + [0],
                                at: destination, memory: &guestMemory)
            returnValue(destination)
        case .wcslen:
            let start = try arg(0)
            var count = 0
            while try guestMemory.readUInt16(at: Self.guestAddress(start, plus: count * 2)) != 0 {
                count += 1
                guard count < Self.maximumGuestStringBytes else {
                    throw X64Sandbox.SandboxError.guestProcessTerminated("A guest wide string had no terminator.")
                }
            }
            returnInt(count)
        case .signal:
            returnValue(0) // SIG_DFL: no host signals are delivered to the guest.
        case .strerror:
            let message = Array("Unknown error \(Int32(truncatingIfNeeded: try arg(0)))".utf8)
                .prefix(X64GuestRuntimeData.strerrorBufferSize - 1)
            try Self.writeBytes(Array(message) + [0], at: X64GuestRuntimeData.strerrorBufferAddress, memory: &guestMemory)
            returnValue(X64GuestRuntimeData.strerrorBufferAddress)
        case .localeconv:
            returnValue(X64GuestRuntimeData.lconvAddress)
        case .lcCodepageFunc:
            returnValue(0) // "C" locale.
        case .mbCurMaxFunc:
            returnValue(1)
        case .fwrite:
            let (total, overflow) = (try arg(1)).multipliedReportingOverflow(by: try arg(2))
            guard !overflow else { returnValue(0); break }
            let bytes = try Self.readBytes(at: try arg(0), count: Int(clamping: total), memory: guestMemory)
            let size = try arg(1)
            returnValue(writeToStream(try arg(3), bytes) && size != 0 ? try arg(2) : 0)
        case .fputc:
            let character = UInt8(truncatingIfNeeded: try arg(0))
            returnInt(writeToStream(try arg(1), [character]) ? Int(character) : -1)
        case .putchar:
            let character = UInt8(truncatingIfNeeded: try arg(0))
            appendConsoleOutput([character])
            returnInt(Int(character))
        case .fputs:
            returnInt(writeToStream(try arg(1), try Self.readCString(at: try arg(0), memory: guestMemory)) ? 0 : -1)
        case .puts:
            appendConsoleOutput(try Self.readCString(at: try arg(0), memory: guestMemory) + [0x0A])
            returnValue(0)
        case .fflush:
            returnValue(0) // Console output is captured unbuffered.
        case .printf, .vprintf, .fprintf, .vfprintf:
            let usesStream = stub == .fprintf || stub == .vfprintf
            let stream = usesStream ? try arg(0) : X64GuestRuntimeData.stdoutAddress
            let formatIndex = usesStream ? 1 : 0
            let format = try Self.readCString(at: try arg(formatIndex), memory: guestMemory)
            var nextIndex = formatIndex + 1
            let vaList = stub == .vprintf || stub == .vfprintf ? try arg(formatIndex + 1) : nil
            var vaOffset = 0
            let memorySnapshot = guestMemory
            let output = try Self.formatPrintf(format, memory: memorySnapshot) {
                if let vaList {
                    // Win64 va_list is a pointer to consecutive 8-byte argument slots.
                    defer { vaOffset += 8 }
                    return try memorySnapshot.readUInt64(at: Self.guestAddress(vaList, plus: vaOffset))
                }
                defer { nextIndex += 1 }
                return try self.win64Argument(nextIndex, isCall: isCall, registers: snapshot, memory: memorySnapshot)
            }
            returnInt(writeToStream(stream, output) ? output.count : -1)
        default:
            return nil
        }
        return nil
    }

    static func compare(_ left: [UInt8], _ right: [UInt8]) -> Int {
        for (a, b) in zip(left, right) where a != b {
            return a < b ? -1 : 1
        }
        return left.count == right.count ? 0 : (left.count < right.count ? -1 : 1)
    }

    /// msvcrt-compatible printf formatting for the common conversions:
    /// d i u x X o c s p % and f F e E g G, with flags, width, precision and length modifiers.
    static func formatPrintf(
        _ format: [UInt8],
        memory: any X64MemoryAccess,
        nextArgument: () throws -> UInt64
    ) throws -> [UInt8] {
        var output: [UInt8] = []
        var index = 0
        func unsupported(_ detail: String) -> Error {
            X64Sandbox.SandboxError.guestProcessTerminated("printf conversion not supported: \(detail)")
        }
        while index < format.count {
            let byte = format[index]
            index += 1
            guard byte == UInt8(ascii: "%") else { output.append(byte); continue }
            guard index < format.count else { break }

            var leftAlign = false, plus = false, space = false, alternate = false, zeroPad = false
            flagLoop: while index < format.count {
                switch format[index] {
                case UInt8(ascii: "-"): leftAlign = true
                case UInt8(ascii: "+"): plus = true
                case UInt8(ascii: " "): space = true
                case UInt8(ascii: "#"): alternate = true
                case UInt8(ascii: "0"): zeroPad = true
                default: break flagLoop
                }
                index += 1
            }
            func readNumber() throws -> Int? {
                if index < format.count, format[index] == UInt8(ascii: "*") {
                    index += 1
                    return Int(Int32(truncatingIfNeeded: try nextArgument()))
                }
                var value: Int?
                while index < format.count, format[index] >= 0x30, format[index] <= 0x39 {
                    value = min((value ?? 0) * 10 + Int(format[index] - 0x30), 4_096)
                    index += 1
                }
                return value
            }
            var width = try readNumber() ?? 0
            if width < 0 { leftAlign = true; width = -width }
            var precision: Int?
            if index < format.count, format[index] == UInt8(ascii: ".") {
                index += 1
                precision = max(0, try readNumber() ?? 0)
            }

            var bits = 32
            func consume(_ text: String) -> Bool {
                let bytes = Array(text.utf8)
                guard index + bytes.count <= format.count, Array(format[index..<index + bytes.count]) == bytes else { return false }
                index += bytes.count
                return true
            }
            if consume("I64") || consume("ll") || consume("z") || consume("j") || consume("t") || consume("I") {
                bits = 64
            } else if consume("I32") || consume("l") || consume("L") {
                bits = 32
            } else if consume("hh") {
                bits = 8
            } else if consume("h") {
                bits = 16
            }
            guard index < format.count else { break }
            let conversion = format[index]
            index += 1

            var body: [UInt8]
            var prefix: [UInt8] = []
            var numericZeroPad = zeroPad && !leftAlign
            switch conversion {
            case UInt8(ascii: "%"):
                output.append(conversion)
                continue
            case UInt8(ascii: "d"), UInt8(ascii: "i"):
                let raw = try nextArgument()
                let value: Int64
                switch bits {
                case 8: value = Int64(Int8(truncatingIfNeeded: raw))
                case 16: value = Int64(Int16(truncatingIfNeeded: raw))
                case 32: value = Int64(Int32(truncatingIfNeeded: raw))
                default: value = Int64(bitPattern: raw)
                }
                body = Array(String(value.magnitude).utf8)
                prefix = value < 0 ? [0x2D] : plus ? [0x2B] : space ? [0x20] : []
                if let precision {
                    numericZeroPad = false
                    if precision == 0 && value == 0 { body = [] }
                    body = Array(repeating: 0x30, count: max(0, precision - body.count)) + body
                }
            case UInt8(ascii: "u"), UInt8(ascii: "x"), UInt8(ascii: "X"), UInt8(ascii: "o"):
                let raw = try nextArgument()
                let value = bits == 64 ? raw : raw & ((UInt64(1) << UInt64(bits)) - 1)
                let radix = conversion == UInt8(ascii: "o") ? 8 : conversion == UInt8(ascii: "u") ? 10 : 16
                body = Array(String(value, radix: radix, uppercase: conversion == UInt8(ascii: "X")).utf8)
                if alternate && value != 0 {
                    if radix == 16 { prefix = conversion == UInt8(ascii: "X") ? [0x30, 0x58] : [0x30, 0x78] }
                    if radix == 8 { body = [0x30] + body }
                }
                if let precision {
                    numericZeroPad = false
                    if precision == 0 && value == 0 { body = [] }
                    body = Array(repeating: 0x30, count: max(0, precision - body.count)) + body
                }
            case UInt8(ascii: "p"):
                // msvcrt prints pointers as 16 uppercase hexadecimal digits.
                let hex = Array(String(try nextArgument(), radix: 16, uppercase: true).utf8)
                body = Array(repeating: 0x30, count: 16 - hex.count) + hex
                numericZeroPad = false
            case UInt8(ascii: "c"):
                body = [UInt8(truncatingIfNeeded: try nextArgument())]
                numericZeroPad = false
            case UInt8(ascii: "s"):
                let pointer = try nextArgument()
                body = pointer == 0
                    ? Array("(null)".utf8)
                    : try readCString(at: pointer, memory: memory, limit: precision)
                if let precision { body = Array(body.prefix(precision)) }
                numericZeroPad = false
            case UInt8(ascii: "f"), UInt8(ascii: "F"), UInt8(ascii: "e"), UInt8(ascii: "E"),
                 UInt8(ascii: "g"), UInt8(ascii: "G"):
                // Win64 varargs pass doubles in integer slots as raw bit patterns.
                let value = Double(bitPattern: try nextArgument())
                var spec = "%"
                if plus { spec += "+" } else if space { spec += " " }
                if alternate { spec += "#" }
                if let precision { spec += ".\(precision)" }
                spec += String(UnicodeScalar(conversion))
                var text = String(format: spec, value)
                // msvcrt.dll prints at least three exponent digits (1.5e+003), unlike C99 libraries.
                if let marker = text.lastIndex(where: { $0 == "e" || $0 == "E" }),
                   text.index(after: marker) < text.endIndex,
                   "+-".contains(text[text.index(after: marker)]) {
                    let digitsStart = text.index(marker, offsetBy: 2)
                    let digits = text[digitsStart...]
                    if digits.count < 3, digits.allSatisfy(\.isNumber) {
                        text.replaceSubrange(digitsStart..., with: String(repeating: "0", count: 3 - digits.count) + digits)
                    }
                }
                if text.hasPrefix("-") || text.hasPrefix("+") || text.hasPrefix(" ") {
                    prefix = [Array(text.utf8)[0]]
                    body = Array(text.utf8.dropFirst())
                } else {
                    body = Array(text.utf8)
                }
                if !value.isFinite { numericZeroPad = false }
            case UInt8(ascii: "n"):
                throw unsupported("%n (disabled, as in msvcrt by default)")
            default:
                throw unsupported("%\(String(UnicodeScalar(conversion)))")
            }

            let length = prefix.count + body.count
            let padding = max(0, width - length)
            if leftAlign {
                output += prefix + body + Array(repeating: 0x20, count: padding)
            } else if numericZeroPad {
                output += prefix + Array(repeating: 0x30, count: padding) + body
            } else {
                output += Array(repeating: 0x20, count: padding) + prefix + body
            }
            guard output.count <= maximumGuestStringBytes else {
                throw X64Sandbox.SandboxError.guestProcessTerminated("printf output exceeded \(maximumGuestStringBytes) bytes.")
            }
        }
        return output
    }
}
