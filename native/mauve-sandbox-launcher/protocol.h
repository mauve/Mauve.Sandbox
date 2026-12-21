/*
 * mauve-sandbox-launcher control protocol, version 2 (FEAT-20, ADR-0018).
 *
 * The caller and the launcher exchange messages over one AF_UNIX
 * SOCK_SEQPACKET socket whose descriptor number is the only command-line
 * argument. Every message is a fixed header followed by a bounded payload in
 * the host's native byte order: both ends always run on the same host.
 * File descriptors travel as SCM_RIGHTS ancillary data on the SPEC message
 * (caller to launcher) and on READY and SECCOMP_NOTIFY_FD (launcher to
 * caller). Mauve.Sandbox/Protocol/LauncherProtocol.cs mirrors these values;
 * keep both files in sync.
 */
#ifndef MAUVE_SANDBOX_PROTOCOL_H
#define MAUVE_SANDBOX_PROTOCOL_H

#include <stdint.h>

#define MS_PROTOCOL_MAGIC UINT32_C(0x5842534d)
#define MS_PROTOCOL_VERSION UINT16_C(2)
#define MS_MAX_SPEC_BYTES 262144U
#define MS_MAX_PASSED_FDS 64U
#define MS_MAX_DETAIL_BYTES 256U

struct ms_header {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t length;
};

enum ms_message_type {
    MS_MSG_SPEC = 1,
    MS_MSG_CONTINUE = 2,
    MS_MSG_ABORT = 3,
    MS_MSG_STAGE = 16,
    MS_MSG_READY = 17,
    MS_MSG_BARRIER = 18,
    MS_MSG_EXECUTED = 19,
    MS_MSG_FAILURE = 20,
    MS_MSG_EXITED = 21,
    MS_MSG_SECCOMP_NOTIFY_FD = 22,
    MS_MSG_OPERATIONS_DONE = 23
};

struct ms_stage_payload {
    uint32_t stage;
    uint32_t reserved;
    uint64_t monotonic_ns;
};

struct ms_ready_payload {
    int32_t pid;
    uint32_t reserved;
};

/*
 * BARRIER carries the host PID of a process inside the new namespaces for
 * AfterNamespaces (so the caller can configure them through /proc/<pid>/ns)
 * and zero for BeforeExec (READY has already identified the workload).
 */
struct ms_barrier_payload {
    uint32_t barrier;
    int32_t pid;
};

struct ms_continue_payload {
    uint32_t barrier;
};

struct ms_failure_payload {
    uint32_t stage;
    int32_t error_number;
    uint32_t category;
    uint32_t detail_length;
};

struct ms_exited_payload {
    int32_t wait_status;
    uint32_t reserved;
    uint64_t user_microseconds;
    uint64_t system_microseconds;
    uint64_t max_rss_kibibytes;
};

/* Failure categories map one-to-one onto MS-SANDBOX diagnostic codes. */
enum ms_failure_category {
    MS_FAILURE_LAUNCHER = 1,
    MS_FAILURE_SPEC = 2,
    MS_FAILURE_UNSUPPORTED = 4,
    MS_FAILURE_FD_POLICY = 5,
    MS_FAILURE_PROTOCOL = 6,
    MS_FAILURE_FILE_OPERATION = 10
};

enum ms_stage {
    MS_STAGE_PROTOCOL = 1,
    MS_STAGE_SPEC = 2,
    MS_STAGE_DESCRIPTORS = 3,
    MS_STAGE_NETWORK = 4,
    MS_STAGE_GROUPS = 5,
    MS_STAGE_NAMESPACES = 6,
    MS_STAGE_ID_MAP = 7,
    MS_STAGE_BARRIER = 8,
    MS_STAGE_CGROUP = 9,
    MS_STAGE_ROOTFS = 10,
    MS_STAGE_MOUNTS = 11,
    MS_STAGE_HOST_SETUP = 12,
    MS_STAGE_WORKING_DIRECTORY = 13,
    MS_STAGE_RLIMITS = 14,
    MS_STAGE_IDENTITY = 15,
    MS_STAGE_FD_ARRANGEMENT = 16,
    MS_STAGE_SECCOMP = 17,
    MS_STAGE_EXEC = 18,
    MS_STAGE_JOIN = 19,
    MS_STAGE_SUPERVISE = 20,
    MS_STAGE_CONFINED = 21,
    MS_STAGE_LANDLOCK = 22,
    MS_STAGE_FILE_OPERATIONS = 23
};

enum ms_barrier {
    MS_BARRIER_AFTER_NAMESPACES = 1,
    MS_BARRIER_BEFORE_EXEC = 2
};

/* Spec records: u16 tag, u16 reserved (zero), u32 length, then the value. */
struct ms_record_header {
    uint16_t tag;
    uint16_t reserved;
    uint32_t length;
};

enum ms_spec_tag {
    MS_TAG_PRIVILEGE = 1,
    MS_TAG_NAMESPACES = 2,
    MS_TAG_NETWORK = 3,
    MS_TAG_UID_MAP = 4,
    MS_TAG_GID_MAP = 5,
    MS_TAG_IDENTITY = 6,
    MS_TAG_CAPABILITIES = 7,
    MS_TAG_RLIMIT = 8,
    MS_TAG_ENVIRONMENT = 9,
    MS_TAG_ARGUMENT = 10,
    MS_TAG_EXECUTABLE = 11,
    MS_TAG_WORKING_DIRECTORY = 12,
    MS_TAG_HOSTNAME = 13,
    MS_TAG_ROOTFS = 14,
    MS_TAG_ROOT_ADOPTION = 15,
    MS_TAG_MOUNT = 16,
    MS_TAG_CGROUP = 17,
    MS_TAG_FD = 18,
    MS_TAG_SECCOMP = 19,
    MS_TAG_SECCOMP_RULE = 20,
    MS_TAG_LIFETIME = 21,
    MS_TAG_BARRIERS = 22,
    MS_TAG_JOIN = 23,
    MS_TAG_LANDLOCK = 24,
    MS_TAG_LANDLOCK_PATH = 25,
    MS_TAG_LANDLOCK_PORT = 26,
    MS_TAG_ROOTFS_MOUNT = 27,
    MS_TAG_MODE = 28,
    MS_TAG_OPERATION_DIRECTORY = 29,
    MS_TAG_FILE_OPERATION = 30,
    MS_TAG_ROOTFS_FD = 31
};

enum ms_spec_mode { MS_MODE_PROCESS = 0, MS_MODE_FILE_OPERATIONS = 1 };

enum ms_privilege { MS_PRIVILEGE_AUTO = 0, MS_PRIVILEGE_ROOT = 1, MS_PRIVILEGE_ROOTLESS = 2 };

enum ms_namespace_flag {
    MS_NS_USER = 1U << 0,
    MS_NS_MOUNT = 1U << 1,
    MS_NS_PID = 1U << 2,
    MS_NS_NET = 1U << 3,
    MS_NS_IPC = 1U << 4,
    MS_NS_UTS = 1U << 5,
    MS_NS_CGROUP = 1U << 6,
    MS_NS_TIME = 1U << 7
};

enum ms_network_mode { MS_NETWORK_ISOLATED = 0, MS_NETWORK_JOIN = 1, MS_NETWORK_HOST = 2 };
#define MS_NETWORK_LOOPBACK_UP 1U

#define MS_IDENTITY_ALLOW_ROOT 1U
#define MS_IDENTITY_TRUSTED_NAMESPACE_HOST 2U
#define MS_CAPABILITIES_AMBIENT 1U
#define MS_EXECUTABLE_PATH_SEARCH 1U
#define MS_ROOTFS_READONLY 1U
#define MS_ROOTFS_NOSUID 2U
#define MS_ROOTFS_NODEV 4U
#define MS_ROOTFS_NOEXEC 8U

enum ms_root_adoption { MS_ADOPTION_NEVER = 0, MS_ADOPTION_ALWAYS = 1, MS_ADOPTION_AUTO = 2 };

enum ms_mount_type {
    MS_MOUNT_TMPFS = 1,
    MS_MOUNT_BIND = 2,
    MS_MOUNT_PROC = 3,
    MS_MOUNT_DEVICES = 4,
    MS_MOUNT_SYMLINK = 5,
    MS_MOUNT_FILESYSTEM = 6,
    MS_MOUNT_DIRECTORY_FD = 7,
    MS_MOUNT_FILE_FD = 8
};

enum ms_fs_parameter_kind { MS_FS_PARAM_FLAG = 1, MS_FS_PARAM_STRING = 2, MS_FS_PARAM_DIRECTORY = 3 };

enum ms_file_operation_kind {
    MS_OP_CHOWN = 1,
    MS_OP_CHMOD = 2,
    MS_OP_MKNOD = 3,
    MS_OP_SETXATTR = 4,
    MS_OP_CLONE_TREE = 5,
    MS_OP_REMOVE_TREE = 6
};

enum ms_node_type { MS_NODE_FIFO = 1, MS_NODE_CHAR = 2, MS_NODE_BLOCK = 3 };
#define MS_CLONE_REQUIRE_REFLINK 1U

enum ms_mount_flag {
    MS_MOUNT_READONLY = 1U << 0,
    MS_MOUNT_NOSUID = 1U << 1,
    MS_MOUNT_NODEV = 1U << 2,
    MS_MOUNT_NOEXEC = 1U << 3,
    MS_MOUNT_RECURSIVE = 1U << 4
};

enum ms_fd_kind {
    MS_FD_CLOSE = 0,
    MS_FD_NULL = 1,
    MS_FD_ZERO = 2,
    MS_FD_FULL = 3,
    MS_FD_PASSED = 4,
    MS_FD_SANDBOX_PATH = 5
};

enum ms_fd_access { MS_ACCESS_READ = 1, MS_ACCESS_WRITE = 2, MS_ACCESS_READ_WRITE = 3 };
#define MS_FD_UNSAFE 1U

enum ms_seccomp_action {
    MS_SECCOMP_KILL_PROCESS = 0,
    MS_SECCOMP_KILL_THREAD = 1,
    MS_SECCOMP_TRAP = 2,
    MS_SECCOMP_ERRNO = 3,
    MS_SECCOMP_LOG = 5,
    MS_SECCOMP_ALLOW = 6,
    MS_SECCOMP_NOTIFY = 7
};

#define MS_SECCOMP_FLAG_LOG 1U
#define MS_SECCOMP_RULE_OPTIONAL 1U

enum ms_seccomp_operator {
    MS_CMP_EQ = 1,
    MS_CMP_NE = 2,
    MS_CMP_LT = 3,
    MS_CMP_LE = 4,
    MS_CMP_GT = 5,
    MS_CMP_GE = 6,
    MS_CMP_MASKED_EQ = 7
};

/*
 * Landlock (FEAT-20-014). LANDLOCK: u64 handled filesystem access, u64 handled
 * network access, u64 scopes. LANDLOCK_PATH: u64 allowed access, u32 flags,
 * u32 reserved, then the path inside the sandbox. LANDLOCK_PORT: u64 allowed
 * network access, u64 port. Bits are the kernel uapi values; bits the running
 * kernel ABI does not know fail closed as unsupported.
 */
#define MS_LANDLOCK_FS_KNOWN UINT64_C(0xffff)
#define MS_LANDLOCK_NET_KNOWN UINT64_C(0x3)
#define MS_LANDLOCK_SCOPE_KNOWN UINT64_C(0x3)
#define MS_LANDLOCK_PATH_OPTIONAL 1U

enum ms_lifetime { MS_LIFETIME_DETACHED = 0, MS_LIFETIME_SUPERVISED = 1 };

#define MS_NO_INDEX UINT32_C(0xffffffff)

#endif
