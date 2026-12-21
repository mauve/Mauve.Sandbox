/*
 * mauve-sandbox-launcher: the privileged half of Mauve.Sandbox (FEAT-20).
 *
 * The launcher receives a declarative, bounded sandbox specification and the
 * file descriptors it references over a SOCK_SEQPACKET control socket
 * (protocol.h), validates all of it before changing any privilege or
 * namespace, and then builds the sandbox: user and other namespaces, id maps,
 * cgroup membership, a private root with caller-described mounts, identity
 * and capability reduction, resource limits, the caller-described descriptor
 * table, and a libseccomp filter. It never interprets workload output and
 * never writes to workload stdio. Consumer policy (paths, ids, profiles,
 * namespace names) is supplied by the caller; nothing here is specific to
 * one product.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/close_range.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/nsfs.h>
#include <linux/openat2.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <seccomp.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include "protocol.h"

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_fsopen
#define SYS_fsopen 430
#endif
#ifndef SYS_fsconfig
#define SYS_fsconfig 431
#endif
#ifndef SYS_fsmount
#define SYS_fsmount 432
#endif
#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif
#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif
#ifndef SYS_copy_file_range
#define SYS_copy_file_range 326
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif
#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif
#ifndef NSFS_MAGIC
#define NSFS_MAGIC 0x6e736673
#endif
#ifndef ANON_INODE_FS_MAGIC
#define ANON_INODE_FS_MAGIC 0x09041934
#endif
#ifndef PIDFS_MAGIC
#define PIDFS_MAGIC 0x50494446
#endif
#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270
#endif
#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11
#endif
#ifndef TRACEFS_MAGIC
#define TRACEFS_MAGIC 0x74726163
#endif
#ifndef SECURITYFS_MAGIC
#define SECURITYFS_MAGIC 0x73636673
#endif

#define MAX_ARGUMENTS 256U
#define MAX_ENVIRONMENT 256U
#define MAX_STRING 4096U
#define MAX_ID_MAPS 8U
#define MAX_RLIMITS 16U
#define MAX_MOUNTS 64U
#define MAX_FS_PARAMETERS 512U
#define MAX_FDS 64U
#define MAX_FD_TARGET 1023U
#define MAX_SECCOMP_RULES 1024U
#define MAX_SECCOMP_ARGS 6U
#define MAX_PATH_COMPONENTS 64U
#define MAX_LANDLOCK_RULES 64U
#define MAX_FILE_OPERATIONS 65536U
#define MAX_TREE_DEPTH 256U
#define MAX_HARDLINKS 4096U
#define LAUNCHER_FAILURE_EXIT 125

#ifndef FSOPEN_CLOEXEC
#define FSOPEN_CLOEXEC 0x00000001U
#endif
#ifndef FSCONFIG_SET_FLAG
#define FSCONFIG_SET_FLAG 0
#endif
#ifndef FSCONFIG_SET_STRING
#define FSCONFIG_SET_STRING 1
#endif
#ifndef FSCONFIG_CMD_CREATE
#define FSCONFIG_CMD_CREATE 6
#endif
#ifndef FSMOUNT_CLOEXEC
#define FSMOUNT_CLOEXEC 0x00000001U
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004U
#endif
#ifndef MOVE_MOUNT_T_EMPTY_PATH
#define MOVE_MOUNT_T_EMPTY_PATH 0x00000040U
#endif
#ifndef MOUNT_ATTR_RDONLY
#define MOUNT_ATTR_RDONLY 0x00000001ULL
#endif
#ifndef MOUNT_ATTR_NOSUID
#define MOUNT_ATTR_NOSUID 0x00000002ULL
#endif
#ifndef MOUNT_ATTR_NODEV
#define MOUNT_ATTR_NODEV 0x00000004ULL
#endif
#ifndef MOUNT_ATTR_NOEXEC
#define MOUNT_ATTR_NOEXEC 0x00000008ULL
#endif

struct id_map {
    uint32_t inside;
    uint32_t outside;
    uint32_t count;
};

struct rlimit_entry {
    uint32_t resource;
    uint64_t soft;
    uint64_t hard;
};

struct mount_entry {
    uint32_t type;
    uint32_t flags;
    uint32_t mode;
    int tree_fd;
    uint64_t size;
    const char *target;
    const char *source;
    const char *fs_type;
    size_t parameter_count;
    struct fs_parameter {
        uint32_t kind;
        const char *key;
        const char *value;
        uint32_t directory_fd;
    } parameters[MAX_FS_PARAMETERS];
};

struct file_operation {
    uint32_t kind;
    uint32_t directory;
    uint32_t second_directory;
    uint32_t first;
    uint32_t second;
    uint32_t third;
    uint32_t fourth;
    const char *path;
    const char *second_path;
    const uint8_t *value;
    size_t value_length;
};

struct fd_entry {
    uint32_t target;
    uint32_t kind;
    uint32_t source;
    uint32_t access;
    uint32_t flags;
    uint32_t open_flags;
    uint32_t mode;
    const char *path;
    int descriptor;
};

struct seccomp_argument {
    uint32_t index;
    uint32_t op;
    uint64_t value;
    uint64_t mask;
};

struct seccomp_rule {
    uint32_t action;
    uint32_t action_data;
    uint32_t flags;
    uint32_t argument_count;
    struct seccomp_argument arguments[MAX_SECCOMP_ARGS];
    const char *name;
};

struct landlock_path {
    uint64_t access;
    uint32_t flags;
    const char *path;
};

struct landlock_port {
    uint64_t access;
    uint64_t port;
};

struct spec {
    uint32_t mode;
    bool has_privilege;
    uint32_t privilege;
    bool has_namespaces;
    uint32_t namespaces;
    bool has_network;
    uint32_t network_mode;
    uint32_t network_fd;
    uint32_t network_flags;
    struct id_map uid_maps[MAX_ID_MAPS];
    size_t uid_map_count;
    struct id_map gid_maps[MAX_ID_MAPS];
    size_t gid_map_count;
    bool has_identity;
    uint32_t uid;
    uint32_t gid;
    uint32_t identity_flags;
    uint64_t capabilities;
    uint32_t capability_flags;
    struct rlimit_entry rlimits[MAX_RLIMITS];
    size_t rlimit_count;
    const char *environment[MAX_ENVIRONMENT + 1U];
    size_t environment_count;
    const char *arguments[MAX_ARGUMENTS + 1U];
    size_t argument_count;
    const char *executable;
    uint32_t executable_flags;
    const char *working_directory;
    const char *hostname;
    const char *rootfs;
    uint32_t rootfs_flags;
    uint32_t rootfs_fd;
    bool has_root_adoption;
    uint32_t root_adoption;
    const char *root_adoption_path;
    struct mount_entry mounts[MAX_MOUNTS];
    size_t mount_count;
    bool has_rootfs_mount;
    struct mount_entry rootfs_mount;
    uint32_t cgroup_fd;
    struct fd_entry fds[MAX_FDS];
    size_t fd_count;
    bool has_seccomp;
    uint32_t seccomp_default;
    uint32_t seccomp_default_data;
    uint32_t seccomp_flags;
    struct seccomp_rule rules[MAX_SECCOMP_RULES];
    size_t rule_count;
    uint32_t lifetime;
    uint32_t barriers;
    uint32_t join_fd;
    bool has_landlock;
    uint64_t landlock_fs;
    uint64_t landlock_net;
    uint64_t landlock_scoped;
    struct landlock_path landlock_paths[MAX_LANDLOCK_RULES];
    size_t landlock_path_count;
    struct landlock_port landlock_ports[MAX_LANDLOCK_RULES];
    size_t landlock_port_count;
    uint32_t operation_directories[MAX_FDS];
    size_t operation_directory_count;
    struct file_operation operations[MAX_FILE_OPERATIONS];
    size_t operation_count;
};

static int control_fd = -1;
static int status_fd = -1;
static int root_tree_fd = -1;
static bool stderr_available = true;
static unsigned int current_stage = MS_STAGE_PROTOCOL;
static struct spec spec;
static int passed_fds[MS_MAX_PASSED_FDS];
static size_t passed_fd_count;
static bool passed_fd_used[MS_MAX_PASSED_FDS];
static char string_arena[MS_MAX_SPEC_BYTES + MS_MAX_SPEC_BYTES / 2U];
static size_t string_arena_used;
static uint8_t binary_arena[MS_MAX_SPEC_BYTES];
static size_t binary_arena_used;
static scmp_filter_ctx main_filter;
static scmp_filter_ctx notify_filter;
static unsigned long capability_last = 40UL;

static void make_pipe(int descriptors[2]);
static void map_user_namespace(pid_t target);
static bool rootless_maps_valid(const struct id_map *maps, size_t count, uint32_t caller);
static void check_namespace_support(void);

static const char *category_code(uint32_t category)
{
    switch (category) {
    case MS_FAILURE_SPEC: return "MS-SANDBOX-0002";
    case MS_FAILURE_UNSUPPORTED: return "MS-SANDBOX-0004";
    case MS_FAILURE_FD_POLICY: return "MS-SANDBOX-0005";
    case MS_FAILURE_PROTOCOL: return "MS-SANDBOX-0006";
    case MS_FAILURE_FILE_OPERATION: return "MS-SANDBOX-0017";
    default: return "MS-SANDBOX-0001";
    }
}

static uint64_t monotonic_ns(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

/*
 * Sends one message. MSG_NOSIGNAL keeps a vanished caller from killing the
 * launcher with SIGPIPE; the caller's disappearance is observed instead.
 */
static bool send_message(
    uint16_t type,
    const void *first,
    size_t first_length,
    const void *second,
    size_t second_length,
    const int *descriptors,
    size_t descriptor_count)
{
    if (control_fd < 0) {
        return false;
    }
    struct ms_header header = {
        .magic = MS_PROTOCOL_MAGIC,
        .version = MS_PROTOCOL_VERSION,
        .type = type,
        .length = (uint32_t)(first_length + second_length)
    };
    struct iovec vectors[3] = {
        { .iov_base = &header, .iov_len = sizeof(header) },
        { .iov_base = (void *)(uintptr_t)first, .iov_len = first_length },
        { .iov_base = (void *)(uintptr_t)second, .iov_len = second_length }
    };
    union {
        char buffer[CMSG_SPACE(sizeof(int) * 2U)];
        struct cmsghdr align;
    } control;
    memset(&control, 0, sizeof(control));
    struct msghdr message = {
        .msg_iov = vectors,
        .msg_iovlen = 3
    };
    if (descriptor_count > 0) {
        message.msg_control = control.buffer;
        /* glibc and musl disagree on these field types; both hold the bounded size. */
        size_t control_length = CMSG_SPACE(sizeof(int) * descriptor_count);
        size_t entry_length = CMSG_LEN(sizeof(int) * descriptor_count);
        message.msg_controllen = (socklen_t)control_length;
        struct cmsghdr *entry = CMSG_FIRSTHDR(&message);
        entry->cmsg_level = SOL_SOCKET;
        entry->cmsg_type = SCM_RIGHTS;
        entry->cmsg_len = (socklen_t)entry_length;
        memcpy(CMSG_DATA(entry), descriptors, sizeof(int) * descriptor_count);
    }
    ssize_t sent;
    do {
        sent = sendmsg(control_fd, &message, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    return sent == (ssize_t)(sizeof(header) + first_length + second_length);
}

static void report_stage(unsigned int stage)
{
    current_stage = stage;
    struct ms_stage_payload payload = {
        .stage = stage,
        .monotonic_ns = monotonic_ns()
    };
    (void)send_message(MS_MSG_STAGE, &payload, sizeof(payload), NULL, 0, NULL, 0);
}

static void set_stage(unsigned int stage)
{
    current_stage = stage;
}

/*
 * Fails closed. The failure travels on the control socket; stderr is only a
 * secondary channel and is never used once the workload's descriptor table
 * has been arranged, because fd 2 then belongs to the workload.
 */
static _Noreturn void fail_with(uint32_t category, int error_number, const char *message)
{
    struct ms_failure_payload payload = {
        .stage = current_stage,
        .error_number = error_number,
        .category = category
    };
    size_t length = strnlen(message, MS_MAX_DETAIL_BYTES);
    payload.detail_length = (uint32_t)length;
    (void)send_message(MS_MSG_FAILURE, &payload, sizeof(payload), message, length, NULL, 0);
    if (status_fd >= 0) {
        const char token = 'f';
        (void)!write(status_fd, &token, sizeof(token));
    }
    if (stderr_available) {
        if (error_number == 0) {
            (void)fprintf(
                stderr,
                "[%s] mauve-sandbox-launcher: stage %u: %s\n",
                category_code(category),
                current_stage,
                message);
        } else {
            (void)fprintf(
                stderr,
                "[%s] mauve-sandbox-launcher: stage %u: %s: %s\n",
                category_code(category),
                current_stage,
                message,
                strerror(error_number));
        }
    }
    _exit(LAUNCHER_FAILURE_EXIT);
}

static _Noreturn void fail(const char *message)
{
    int error_number = errno == 0 ? EINVAL : errno;
    fail_with(error_number == ENOSYS ? MS_FAILURE_UNSUPPORTED : MS_FAILURE_LAUNCHER, error_number, message);
}

static _Noreturn void reject_spec(const char *message)
{
    fail_with(MS_FAILURE_SPEC, EINVAL, message);
}

static _Noreturn void reject_protocol(const char *message)
{
    fail_with(MS_FAILURE_PROTOCOL, EPROTO, message);
}

static _Noreturn void reject_fd(const char *message)
{
    fail_with(MS_FAILURE_FD_POLICY, EBADF, message);
}

/*
 * CMSG_NXTHDR equivalent that is clean under -Wconversion on both glibc and
 * musl (musl's macro mixes signed and unsigned arithmetic).
 */
static struct cmsghdr *next_control_header(struct msghdr *message, struct cmsghdr *entry)
{
    size_t alignment = sizeof(size_t);
    size_t advance = ((size_t)entry->cmsg_len + alignment - 1U) & ~(alignment - 1U);
    uintptr_t next = (uintptr_t)entry + advance;
    uintptr_t end = (uintptr_t)message->msg_control + (size_t)message->msg_controllen;
    if ((size_t)entry->cmsg_len < sizeof(struct cmsghdr) || next < (uintptr_t)entry ||
        next > end || end - next < sizeof(struct cmsghdr)) {
        return NULL;
    }
    return (struct cmsghdr *)next;
}

/*
 * Receives exactly one message. Truncated payloads or ancillary data are
 * protocol violations; received descriptors are always close-on-exec.
 */
static size_t receive_message(
    uint16_t *type,
    uint8_t *payload,
    size_t payload_capacity,
    int *descriptors,
    size_t descriptor_capacity,
    size_t *descriptor_count)
{
    struct ms_header header;
    struct iovec vectors[2] = {
        { .iov_base = &header, .iov_len = sizeof(header) },
        { .iov_base = payload, .iov_len = payload_capacity }
    };
    union {
        char buffer[CMSG_SPACE(sizeof(int) * MS_MAX_PASSED_FDS)];
        struct cmsghdr align;
    } control;
    memset(&control, 0, sizeof(control));
    struct msghdr message = {
        .msg_iov = vectors,
        .msg_iovlen = 2,
        .msg_control = control.buffer,
        .msg_controllen = sizeof(control.buffer)
    };
    ssize_t received;
    do {
        received = recvmsg(control_fd, &message, MSG_CMSG_CLOEXEC);
    } while (received < 0 && errno == EINTR);
    if (received == 0) {
        errno = EPIPE;
        fail("caller closed the control socket");
    }
    if (received < 0) {
        fail("receive control message");
    }
    size_t count = 0;
    for (struct cmsghdr *entry = CMSG_FIRSTHDR(&message); entry != NULL;
         entry = next_control_header(&message, entry)) {
        if ((size_t)entry->cmsg_len < CMSG_LEN(0)) {
            reject_protocol("malformed ancillary data");
        }
        if (entry->cmsg_level != SOL_SOCKET || entry->cmsg_type != SCM_RIGHTS) {
            reject_protocol("unexpected ancillary data");
        }
        size_t entry_count = (entry->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        if (count + entry_count > descriptor_capacity) {
            reject_protocol("too many descriptors");
        }
        memcpy(&descriptors[count], CMSG_DATA(entry), sizeof(int) * entry_count);
        count += entry_count;
    }
    *descriptor_count = count;
    if ((message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0) {
        reject_protocol("control message truncated");
    }
    if ((size_t)received < sizeof(header) || header.magic != MS_PROTOCOL_MAGIC ||
        header.version != MS_PROTOCOL_VERSION ||
        header.length != (size_t)received - sizeof(header)) {
        reject_protocol("malformed control message header");
    }
    *type = header.type;
    return header.length;
}

/* Waits for CONTINUE(barrier); ABORT or a vanished caller ends the launch. */
static void await_barrier(uint32_t barrier, pid_t pid)
{
    set_stage(MS_STAGE_BARRIER);
    struct ms_barrier_payload payload = { .barrier = barrier, .pid = (int32_t)pid };
    if (!send_message(MS_MSG_BARRIER, &payload, sizeof(payload), NULL, 0, NULL, 0)) {
        fail("report barrier");
    }
    uint8_t buffer[64];
    int descriptors[1];
    size_t descriptor_count = 0;
    uint16_t type = 0;
    size_t length = receive_message(&type, buffer, sizeof(buffer), descriptors, 1, &descriptor_count);
    if (descriptor_count != 0) {
        reject_protocol("barrier reply carried descriptors");
    }
    if (type == MS_MSG_ABORT) {
        errno = ECANCELED;
        fail("caller aborted the launch");
    }
    struct ms_continue_payload reply;
    if (type != MS_MSG_CONTINUE || length != sizeof(reply)) {
        reject_protocol("expected CONTINUE");
    }
    memcpy(&reply, buffer, sizeof(reply));
    if (reply.barrier != barrier) {
        reject_protocol("CONTINUE named the wrong barrier");
    }
}

struct reader {
    const uint8_t *cursor;
    size_t remaining;
};

static uint32_t read_u32(struct reader *reader)
{
    uint32_t value;
    if (reader->remaining < sizeof(value)) {
        reject_spec("truncated record");
    }
    memcpy(&value, reader->cursor, sizeof(value));
    reader->cursor += sizeof(value);
    reader->remaining -= sizeof(value);
    return value;
}

static uint64_t read_u64(struct reader *reader)
{
    uint64_t value;
    if (reader->remaining < sizeof(value)) {
        reject_spec("truncated record");
    }
    memcpy(&value, reader->cursor, sizeof(value));
    reader->cursor += sizeof(value);
    reader->remaining -= sizeof(value);
    return value;
}

/* Copies a bounded string that must not contain NUL or a newline. */
static const char *read_string(struct reader *reader, size_t length, bool allow_empty)
{
    if (length > reader->remaining || length > MAX_STRING || (!allow_empty && length == 0)) {
        reject_spec("invalid string length");
    }
    if (string_arena_used + length + 1U > sizeof(string_arena)) {
        reject_spec("specification strings too large");
    }
    char *value = &string_arena[string_arena_used];
    memcpy(value, reader->cursor, length);
    value[length] = '\0';
    if (memchr(value, '\0', length) != NULL || memchr(value, '\n', length) != NULL) {
        reject_spec("string contains NUL or newline");
    }
    string_arena_used += length + 1U;
    reader->cursor += length;
    reader->remaining -= length;
    return value;
}

static const uint8_t *read_bytes(struct reader *reader, size_t length)
{
    if (length > reader->remaining || length > MAX_STRING) {
        reject_spec("invalid byte value length");
    }
    if (binary_arena_used + length > sizeof(binary_arena)) {
        reject_spec("specification byte values too large");
    }
    uint8_t *value = &binary_arena[binary_arena_used];
    memcpy(value, reader->cursor, length);
    binary_arena_used += length;
    reader->cursor += length;
    reader->remaining -= length;
    return value;
}

static const char *read_rest(struct reader *reader, bool allow_empty)
{
    return read_string(reader, reader->remaining, allow_empty);
}

static void require_end(const struct reader *reader)
{
    if (reader->remaining != 0) {
        reject_spec("record has trailing bytes");
    }
}

static void read_id_map(struct reader *reader, struct id_map *maps, size_t *count)
{
    if (*count == MAX_ID_MAPS) {
        reject_spec("too many id map entries");
    }
    struct id_map map = {
        .inside = read_u32(reader),
        .outside = read_u32(reader),
        .count = read_u32(reader)
    };
    require_end(reader);
    if (map.count == 0 || (uint64_t)map.inside + map.count > UINT32_MAX ||
        (uint64_t)map.outside + map.count > UINT32_MAX) {
        reject_spec("invalid id map entry");
    }
    maps[(*count)++] = map;
}

static bool valid_environment_entry(const char *entry)
{
    const char *separator = strchr(entry, '=');
    if (separator == NULL || separator == entry) {
        return false;
    }
    if (!((entry[0] >= 'A' && entry[0] <= 'Z') || (entry[0] >= 'a' && entry[0] <= 'z') ||
          entry[0] == '_')) {
        return false;
    }
    for (const char *character = entry + 1; character < separator; character++) {
        if (!((*character >= 'A' && *character <= 'Z') || (*character >= 'a' && *character <= 'z') ||
              (*character >= '0' && *character <= '9') || *character == '_')) {
            return false;
        }
    }
    return true;
}

/* Absolute, normalized: no empty, "." or ".." components and no trailing slash. */
static bool valid_absolute_path(const char *path)
{
    if (path == NULL || path[0] != '/') {
        return false;
    }

    if (strcmp(path, "/") == 0) {
        return true;
    }
    const char *component = path + 1;
    while (*component != '\0') {
        const char *end = strchr(component, '/');
        size_t length = end == NULL ? strlen(component) : (size_t)(end - component);
        if (length == 0 || length > NAME_MAX || (length == 1 && component[0] == '.') ||
            (length == 2 && component[0] == '.' && component[1] == '.')) {
            return false;
        }
        if (end == NULL) {
            break;
        }
        component = end + 1;
        if (*component == '\0') {
            return false;
        }
    }
    return true;
}

static bool valid_pattern(const char *value, size_t maximum, bool plus)
{
    size_t length = strlen(value);
    if (length == 0 || length > maximum) {
        return false;
    }
    for (size_t index = 0; index < length; index++) {
        char character = value[index];
        if (!((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
              character == '.' || character == '_' || character == '-' || (plus && character == '+'))) {
            return false;
        }
    }
    return true;
}

static bool valid_fs_type(const char *value)
{
    return valid_pattern(value, 64U, false);
}

static bool valid_fs_key(const char *value)
{
    return valid_pattern(value, 64U, true);
}

static bool valid_relative_path(const char *path, bool allow_dot)
{
    if (path == NULL || path[0] == '\0' || path[0] == '/') {
        return false;
    }
    if (strcmp(path, ".") == 0) {
        return allow_dot;
    }
    const char *component = path;
    while (*component != '\0') {
        const char *end = strchr(component, '/');
        size_t length = end == NULL ? strlen(component) : (size_t)(end - component);
        if (length == 0 || length > NAME_MAX || (length == 1 && component[0] == '.') ||
            (length == 2 && component[0] == '.' && component[1] == '.')) {
            return false;
        }
        if (end == NULL) {
            break;
        }
        component = end + 1;
        if (*component == '\0') {
            return false;
        }
    }
    return true;
}

static void read_mount_entry(struct reader *reader, struct mount_entry *entry, bool root_mount)
{
    entry->type = read_u32(reader);
    entry->flags = read_u32(reader);
    entry->mode = read_u32(reader);
    entry->tree_fd = -1;
    uint32_t target_length = read_u32(reader);
    entry->size = read_u64(reader);
    uint32_t source_length = read_u32(reader);
    uint32_t fs_type_length = read_u32(reader);
    entry->target = read_string(reader, target_length, false);
    entry->source = read_string(reader, source_length, true);
    entry->fs_type = read_string(reader, fs_type_length, true);
    while (reader->remaining > 0) {
        if (entry->parameter_count == MAX_FS_PARAMETERS) {
            reject_spec("too many filesystem parameters");
        }
        struct fs_parameter *parameter = &entry->parameters[entry->parameter_count++];
        parameter->kind = read_u32(reader);
        uint32_t key_length = read_u32(reader);
        uint32_t value_length = read_u32(reader);
        parameter->key = read_string(reader, key_length, false);
        if (parameter->kind == MS_FS_PARAM_DIRECTORY) {
            if (value_length != sizeof(uint32_t)) {
                reject_spec("invalid filesystem directory descriptor");
            }
            parameter->directory_fd = read_u32(reader);
            parameter->value = "";
        } else {
            parameter->value = read_string(reader, value_length, true);
        }
        if ((parameter->kind != MS_FS_PARAM_FLAG && parameter->kind != MS_FS_PARAM_STRING &&
             parameter->kind != MS_FS_PARAM_DIRECTORY) ||
            !valid_fs_key(parameter->key) ||
            (parameter->kind == MS_FS_PARAM_FLAG && parameter->value[0] != '\0')) {
            reject_spec("invalid filesystem parameter");
        }
    }
    if (entry->type < MS_MOUNT_TMPFS || entry->type > MS_MOUNT_FILE_FD ||
        (entry->flags & ~(uint32_t)(MS_MOUNT_READONLY | MS_MOUNT_NOSUID | MS_MOUNT_NODEV |
                                    MS_MOUNT_NOEXEC | MS_MOUNT_RECURSIVE)) != 0 ||
        entry->mode > 07777U || (root_mount && entry->type != MS_MOUNT_FILESYSTEM) ||
        !valid_absolute_path(entry->target) || (!root_mount && strcmp(entry->target, "/") == 0) ||
        (root_mount && strcmp(entry->target, "/") != 0)) {
        reject_spec("invalid mount");
    }
    bool needs_source = entry->type == MS_MOUNT_BIND || entry->type == MS_MOUNT_SYMLINK;
    if (entry->type == MS_MOUNT_FILESYSTEM) {
        if ((entry->flags & MS_MOUNT_RECURSIVE) != 0 || entry->mode != 0 || entry->size != 0 ||
            !valid_fs_type(entry->fs_type)) {
            reject_spec("invalid filesystem mount");
        }
    } else if (entry->fs_type[0] != '\0' || entry->parameter_count != 0 || needs_source != (entry->source[0] != '\0') ||
        (entry->type == MS_MOUNT_BIND && !valid_absolute_path(entry->source))) {
        reject_spec("invalid mount source");
    }
    if ((entry->type == MS_MOUNT_DIRECTORY_FD || entry->type == MS_MOUNT_FILE_FD) &&
        ((entry->flags & MS_MOUNT_RECURSIVE) != 0 || entry->size != 0)) {
        reject_spec("invalid descriptor mount");
    }
    if ((entry->type == MS_MOUNT_TMPFS || entry->type == MS_MOUNT_DEVICES) &&
        (entry->size == 0 || entry->size > (UINT64_C(1) << 40))) {
        reject_spec("invalid tmpfs size");
    }
}

static void read_mount(struct reader *reader)
{
    if (spec.mount_count == MAX_MOUNTS) {
        reject_spec("too many mounts");
    }
    read_mount_entry(reader, &spec.mounts[spec.mount_count++], false);
}

static void read_file_operation(struct reader *reader)
{
    if (spec.operation_count == MAX_FILE_OPERATIONS) {
        reject_spec("too many file operations");
    }
    struct file_operation *operation = &spec.operations[spec.operation_count++];
    operation->kind = read_u32(reader);
    operation->directory = read_u32(reader);
    operation->second_directory = read_u32(reader);
    operation->first = read_u32(reader);
    operation->second = read_u32(reader);
    operation->third = read_u32(reader);
    operation->fourth = read_u32(reader);
    uint32_t path_length = read_u32(reader);
    uint32_t second_path_length = read_u32(reader);
    uint32_t value_length = read_u32(reader);
    if (read_u32(reader) != 0U || read_u32(reader) != 0U) {
        reject_spec("invalid file operation");
    }
    operation->path = read_string(reader, path_length, false);
    operation->second_path = read_string(reader, second_path_length, true);
    operation->value = read_bytes(reader, value_length);
    operation->value_length = value_length;
    if (operation->kind < MS_OP_CHOWN || operation->kind > MS_OP_REMOVE_TREE ||
        operation->directory >= spec.operation_directory_count ||
        (operation->second_directory != MS_NO_INDEX && operation->second_directory >= spec.operation_directory_count)) {
        reject_spec("invalid file operation");
    }
    bool allow_dot = operation->kind == MS_OP_CLONE_TREE || operation->kind == MS_OP_REMOVE_TREE;
    if (!valid_relative_path(operation->path, allow_dot)) {
        reject_spec("invalid file operation path");
    }
    switch (operation->kind) {
    case MS_OP_CHOWN:
        if (operation->second_directory != MS_NO_INDEX || operation->second_path[0] != '\0' ||
            operation->value_length != 0) {
            reject_spec("invalid chown operation");
        }
        break;
    case MS_OP_CHMOD:
        if (operation->second_directory != MS_NO_INDEX || operation->second_path[0] != '\0' ||
            operation->value_length != 0 || operation->first > 07777U) {
            reject_spec("invalid chmod operation");
        }
        break;
    case MS_OP_MKNOD:
        if (operation->second_directory != MS_NO_INDEX || operation->second_path[0] != '\0' ||
            operation->value_length != 0 || operation->first < MS_NODE_FIFO || operation->first > MS_NODE_BLOCK ||
            operation->second > 07777U) {
            reject_spec("invalid mknod operation");
        }
        break;
    case MS_OP_SETXATTR:
        if (operation->second_directory != MS_NO_INDEX || operation->second_path[0] == '\0') {
            reject_spec("invalid setxattr operation");
        }
        break;
    case MS_OP_CLONE_TREE:
        if (operation->second_directory == MS_NO_INDEX || !valid_relative_path(operation->second_path, false) ||
            operation->value_length != 0 || (operation->first & ~MS_CLONE_REQUIRE_REFLINK) != 0) {
            reject_spec("invalid clone operation");
        }
        break;
    default:
        if (operation->second_directory != MS_NO_INDEX || operation->second_path[0] != '\0' ||
            operation->value_length != 0) {
            reject_spec("invalid remove operation");
        }
        break;
    }
}

static void read_fd(struct reader *reader)
{
    if (spec.fd_count == MAX_FDS) {
        reject_spec("too many descriptors");
    }
    struct fd_entry *entry = &spec.fds[spec.fd_count++];
    entry->target = read_u32(reader);
    entry->kind = read_u32(reader);
    entry->source = read_u32(reader);
    entry->access = read_u32(reader);
    entry->flags = read_u32(reader);
    entry->open_flags = read_u32(reader);
    entry->mode = read_u32(reader);
    (void)read_u32(reader);
    entry->path = read_rest(reader, true);
    entry->descriptor = -1;
    if (entry->target > MAX_FD_TARGET || entry->kind > MS_FD_SANDBOX_PATH ||
        (entry->flags & ~MS_FD_UNSAFE) != 0 || entry->mode > 07777U) {
        reject_spec("invalid descriptor entry");
    }
    if (entry->kind != MS_FD_CLOSE &&
        (entry->access < MS_ACCESS_READ || entry->access > MS_ACCESS_READ_WRITE)) {
        reject_spec("invalid descriptor access");
    }
    if ((entry->kind == MS_FD_PASSED) != (entry->source != MS_NO_INDEX)) {
        reject_spec("descriptor source index mismatch");
    }
    const uint32_t allowed_open_flags =
        (uint32_t)(O_CREAT | O_TRUNC | O_APPEND | O_EXCL | O_NOFOLLOW);
    if ((entry->kind == MS_FD_SANDBOX_PATH) != (entry->path[0] != '\0') ||
        (entry->kind == MS_FD_SANDBOX_PATH && !valid_absolute_path(entry->path)) ||
        (entry->open_flags & ~allowed_open_flags) != 0 ||
        (entry->kind != MS_FD_SANDBOX_PATH && entry->open_flags != 0)) {
        reject_spec("invalid descriptor path");
    }
    for (size_t index = 0; index + 1U < spec.fd_count; index++) {
        if (spec.fds[index].target == entry->target) {
            reject_spec("duplicate descriptor target");
        }
    }
}

static void read_seccomp_rule(struct reader *reader)
{
    if (spec.rule_count == MAX_SECCOMP_RULES) {
        reject_spec("too many seccomp rules");
    }
    struct seccomp_rule *rule = &spec.rules[spec.rule_count++];
    rule->action = read_u32(reader);
    rule->action_data = read_u32(reader);
    rule->flags = read_u32(reader);
    rule->argument_count = read_u32(reader);
    if (rule->argument_count > MAX_SECCOMP_ARGS || (rule->flags & ~MS_SECCOMP_RULE_OPTIONAL) != 0) {
        reject_spec("invalid seccomp rule");
    }
    for (uint32_t index = 0; index < rule->argument_count; index++) {
        struct seccomp_argument *argument = &rule->arguments[index];
        argument->index = read_u32(reader);
        argument->op = read_u32(reader);
        argument->value = read_u64(reader);
        argument->mask = read_u64(reader);
        if (argument->index > 5U || argument->op < MS_CMP_EQ || argument->op > MS_CMP_MASKED_EQ) {
            reject_spec("invalid seccomp argument predicate");
        }
    }
    rule->name = read_rest(reader, false);
}

static void read_landlock_path(struct reader *reader)
{
    if (spec.landlock_path_count == MAX_LANDLOCK_RULES) {
        reject_spec("too many landlock path rules");
    }
    struct landlock_path *rule = &spec.landlock_paths[spec.landlock_path_count++];
    rule->access = read_u64(reader);
    rule->flags = read_u32(reader);
    if (read_u32(reader) != 0U) {
        reject_spec("invalid landlock path rule");
    }
    rule->path = read_rest(reader, false);
}

static void parse_spec(const uint8_t *payload, size_t length)
{
    set_stage(MS_STAGE_SPEC);
    memset(&spec, 0, sizeof(spec));
    spec.cgroup_fd = MS_NO_INDEX;
    spec.rootfs_fd = MS_NO_INDEX;
    spec.network_fd = MS_NO_INDEX;
    spec.join_fd = MS_NO_INDEX;
    spec.mode = MS_MODE_PROCESS;
    struct reader message = { .cursor = payload, .remaining = length };
    while (message.remaining > 0) {
        struct ms_record_header header;
        if (message.remaining < sizeof(header)) {
            reject_spec("truncated record header");
        }
        memcpy(&header, message.cursor, sizeof(header));
        message.cursor += sizeof(header);
        message.remaining -= sizeof(header);
        if (header.reserved != 0 || header.length > message.remaining) {
            reject_spec("invalid record header");
        }
        struct reader record = { .cursor = message.cursor, .remaining = header.length };
        message.cursor += header.length;
        message.remaining -= header.length;
        switch (header.tag) {
        case MS_TAG_MODE:
            spec.mode = read_u32(&record);
            if (spec.mode > MS_MODE_FILE_OPERATIONS) {
                reject_spec("invalid spec mode");
            }
            break;
        case MS_TAG_PRIVILEGE:
            spec.has_privilege = true;
            spec.privilege = read_u32(&record);
            if (spec.privilege > MS_PRIVILEGE_ROOTLESS) {
                reject_spec("invalid privilege");
            }
            break;
        case MS_TAG_NAMESPACES:
            spec.has_namespaces = true;
            spec.namespaces = read_u32(&record);
            break;
        case MS_TAG_NETWORK:
            spec.has_network = true;
            spec.network_mode = read_u32(&record);
            spec.network_fd = read_u32(&record);
            spec.network_flags = read_u32(&record);
            break;
        case MS_TAG_UID_MAP:
            read_id_map(&record, spec.uid_maps, &spec.uid_map_count);
            break;
        case MS_TAG_GID_MAP:
            read_id_map(&record, spec.gid_maps, &spec.gid_map_count);
            break;
        case MS_TAG_IDENTITY:
            spec.has_identity = true;
            spec.uid = read_u32(&record);
            spec.gid = read_u32(&record);
            spec.identity_flags = read_u32(&record);
            break;
        case MS_TAG_CAPABILITIES:
            spec.capabilities = read_u64(&record);
            spec.capability_flags = read_u32(&record);
            break;
        case MS_TAG_RLIMIT:
            if (spec.rlimit_count == MAX_RLIMITS) {
                reject_spec("too many resource limits");
            }
            spec.rlimits[spec.rlimit_count].resource = read_u32(&record);
            (void)read_u32(&record);
            spec.rlimits[spec.rlimit_count].soft = read_u64(&record);
            spec.rlimits[spec.rlimit_count].hard = read_u64(&record);
            if (spec.rlimits[spec.rlimit_count].resource >= RLIM_NLIMITS ||
                spec.rlimits[spec.rlimit_count].soft > spec.rlimits[spec.rlimit_count].hard) {
                reject_spec("invalid resource limit");
            }
            spec.rlimit_count++;
            break;
        case MS_TAG_ENVIRONMENT:
            if (spec.environment_count == MAX_ENVIRONMENT) {
                reject_spec("too many environment entries");
            }
            spec.environment[spec.environment_count] = read_rest(&record, false);
            if (!valid_environment_entry(spec.environment[spec.environment_count])) {
                reject_spec("invalid environment entry");
            }
            spec.environment_count++;
            break;
        case MS_TAG_ARGUMENT:
            if (spec.argument_count == MAX_ARGUMENTS) {
                reject_spec("too many arguments");
            }
            spec.arguments[spec.argument_count++] = read_rest(&record, true);
            break;
        case MS_TAG_EXECUTABLE:
            spec.executable_flags = read_u32(&record);
            spec.executable = read_rest(&record, false);
            break;
        case MS_TAG_WORKING_DIRECTORY:
            spec.working_directory = read_rest(&record, false);
            break;
        case MS_TAG_HOSTNAME:
            spec.hostname = read_rest(&record, false);
            break;
        case MS_TAG_ROOTFS:
            spec.rootfs_flags = read_u32(&record);
            spec.rootfs = read_rest(&record, false);
            break;
        case MS_TAG_ROOTFS_FD:
            if (spec.rootfs_fd != MS_NO_INDEX) {
                reject_spec("duplicate root filesystem descriptor");
            }
            spec.rootfs_flags = read_u32(&record);
            spec.rootfs_fd = read_u32(&record);
            if (spec.rootfs_fd == MS_NO_INDEX) {
                reject_spec("invalid root filesystem descriptor index");
            }
            break;
        case MS_TAG_ROOT_ADOPTION:
            spec.has_root_adoption = true;
            spec.root_adoption = read_u32(&record);
            spec.root_adoption_path = read_rest(&record, true);
            break;
        case MS_TAG_MOUNT:
            read_mount(&record);
            break;
        case MS_TAG_ROOTFS_MOUNT:
            if (spec.has_rootfs_mount) {
                reject_spec("duplicate root filesystem mount");
            }
            spec.has_rootfs_mount = true;
            read_mount_entry(&record, &spec.rootfs_mount, true);
            break;
        case MS_TAG_CGROUP:
            spec.cgroup_fd = read_u32(&record);
            break;
        case MS_TAG_FD:
            read_fd(&record);
            break;
        case MS_TAG_SECCOMP:
            spec.has_seccomp = true;
            spec.seccomp_default = read_u32(&record);
            spec.seccomp_default_data = read_u32(&record);
            spec.seccomp_flags = read_u32(&record);
            break;
        case MS_TAG_SECCOMP_RULE:
            read_seccomp_rule(&record);
            break;
        case MS_TAG_LIFETIME:
            spec.lifetime = read_u32(&record);
            break;
        case MS_TAG_BARRIERS:
            spec.barriers = read_u32(&record);
            break;
        case MS_TAG_JOIN:
            spec.join_fd = read_u32(&record);
            break;
        case MS_TAG_LANDLOCK:
            spec.has_landlock = true;
            spec.landlock_fs = read_u64(&record);
            spec.landlock_net = read_u64(&record);
            spec.landlock_scoped = read_u64(&record);
            break;
        case MS_TAG_LANDLOCK_PATH:
            read_landlock_path(&record);
            break;
        case MS_TAG_LANDLOCK_PORT:
            if (spec.landlock_port_count == MAX_LANDLOCK_RULES) {
                reject_spec("too many landlock port rules");
            }
            spec.landlock_ports[spec.landlock_port_count].access = read_u64(&record);
            spec.landlock_ports[spec.landlock_port_count].port = read_u64(&record);
            spec.landlock_port_count++;
            break;
        case MS_TAG_OPERATION_DIRECTORY:
            if (spec.operation_directory_count == MAX_FDS) {
                reject_spec("too many operation directories");
            }
            spec.operation_directories[spec.operation_directory_count++] = read_u32(&record);
            break;
        case MS_TAG_FILE_OPERATION:
            read_file_operation(&record);
            break;
        default:
            reject_spec("unknown record tag");
        }
        require_end(&record);
    }
}

static bool is_join_mode(void)
{
    return spec.join_fd != MS_NO_INDEX;
}

static void require_index(uint32_t index, const char *message)
{
    if (index >= passed_fd_count) {
        reject_spec(message);
    }
    passed_fd_used[index] = true;
}

static void require_mount_parameter_indices(const struct mount_entry *entry)
{
    for (size_t index = 0; index < entry->parameter_count; index++) {
        const struct fs_parameter *parameter = &entry->parameters[index];
        if (parameter->kind == MS_FS_PARAM_DIRECTORY) {
            require_index(parameter->directory_fd, "invalid filesystem directory descriptor index");
        }
    }
}

static bool id_is_mapped(const struct id_map *maps, size_t count, uint32_t id)
{
    for (size_t index = 0; index < count; index++) {
        if (id >= maps[index].inside && (uint64_t)id < (uint64_t)maps[index].inside + maps[index].count) {
            return true;
        }
    }
    return false;
}

/*
 * Cross-record validation. Everything a later stage depends on is checked
 * here, before any privilege, namespace, or filesystem change.
 */
static void validate_spec(void)
{
    set_stage(MS_STAGE_SPEC);
    if (spec.mode == MS_MODE_FILE_OPERATIONS) {
        if (spec.executable != NULL || spec.argument_count != 0 || spec.has_seccomp || spec.rootfs != NULL ||
            spec.rootfs_fd != MS_NO_INDEX ||
            spec.has_rootfs_mount || spec.mount_count != 0 || spec.fd_count != 0 || spec.cgroup_fd != MS_NO_INDEX ||
            spec.join_fd != MS_NO_INDEX || spec.has_landlock || spec.landlock_path_count != 0 ||
            spec.landlock_port_count != 0 || spec.network_fd != MS_NO_INDEX || spec.has_identity ||
            spec.capabilities != 0 || spec.capability_flags != 0 || spec.rlimit_count != 0 ||
            spec.environment_count != 0 || spec.hostname != NULL || spec.has_root_adoption) {
            reject_spec("file-operation mode accepts only privilege, user maps, group maps, directories, and operations");
        }
        if ((spec.namespaces & ~(uint32_t)(MS_NS_USER | MS_NS_MOUNT)) != 0 ||
            (spec.namespaces & (uint32_t)(MS_NS_USER | MS_NS_MOUNT)) != (uint32_t)(MS_NS_USER | MS_NS_MOUNT)) {
            reject_spec("file-operation mode requires only user and mount namespaces");
        }
        if (spec.uid_map_count == 0 || spec.gid_map_count == 0 || spec.operation_directory_count == 0 ||
            spec.operation_count == 0) {
            reject_spec("file-operation mode requires id maps, directories, and operations");
        }
        for (size_t index = 0; index < spec.operation_directory_count; index++) {
            require_index(spec.operation_directories[index], "invalid operation directory descriptor index");
        }
        return;
    }
    if (spec.executable == NULL || spec.argument_count == 0) {
        reject_spec("executable and argv[0] are required");
    }
    if (!spec.has_seccomp) {
        reject_spec("a seccomp policy is required");
    }
    if (spec.seccomp_default == MS_SECCOMP_NOTIFY || (spec.seccomp_flags & ~MS_SECCOMP_FLAG_LOG) != 0) {
        reject_spec("invalid seccomp default action");
    }
    if (spec.lifetime > MS_LIFETIME_SUPERVISED ||
        (spec.barriers & ~(uint32_t)(MS_BARRIER_AFTER_NAMESPACES | MS_BARRIER_BEFORE_EXEC)) != 0) {
        reject_spec("invalid lifetime or barrier set");
    }
    if ((spec.capability_flags & ~MS_CAPABILITIES_AMBIENT) != 0 ||
        (spec.executable_flags & ~MS_EXECUTABLE_PATH_SEARCH) != 0 ||
        (spec.rootfs_flags & ~(uint32_t)(MS_ROOTFS_READONLY | MS_ROOTFS_NOSUID | MS_ROOTFS_NODEV | MS_ROOTFS_NOEXEC)) != 0 ||
        (spec.identity_flags & ~(uint32_t)(MS_IDENTITY_ALLOW_ROOT | MS_IDENTITY_TRUSTED_NAMESPACE_HOST)) != 0) {
        reject_spec("unknown flags");
    }
    if (spec.working_directory == NULL) {
        spec.working_directory = "/";
    }
    if (!valid_absolute_path(spec.working_directory)) {
        reject_spec("working directory must be an absolute normalized path");
    }
    if (!spec.has_identity) {
        reject_spec("an identity is required");
    }
    if ((spec.uid == 0 || spec.gid == 0) && (spec.identity_flags & MS_IDENTITY_ALLOW_ROOT) == 0) {
        reject_spec("sandbox root identity was not allowed");
    }
    if ((spec.identity_flags & MS_IDENTITY_TRUSTED_NAMESPACE_HOST) != 0 &&
        (spec.privilege != MS_PRIVILEGE_ROOTLESS || is_join_mode() || spec.uid != 0 || spec.gid != 0 ||
         spec.uid_map_count < 2 || spec.gid_map_count < 2)) {
        reject_spec("a trusted namespace host requires rootless root identity and multiple uid and gid maps");
    }
    const uint32_t known_namespaces = MS_NS_USER | MS_NS_MOUNT | MS_NS_PID | MS_NS_NET | MS_NS_IPC |
                                      MS_NS_UTS | MS_NS_CGROUP | MS_NS_TIME;
    if ((spec.namespaces & ~known_namespaces) != 0) {
        reject_spec("unknown namespace");
    }
    if (spec.network_mode > MS_NETWORK_HOST || (spec.network_flags & ~MS_NETWORK_LOOPBACK_UP) != 0 ||
        ((spec.network_flags & MS_NETWORK_LOOPBACK_UP) != 0 && spec.network_mode != MS_NETWORK_ISOLATED)) {
        reject_spec("invalid network mode");
    }
    if ((spec.network_mode == MS_NETWORK_JOIN) != (spec.network_fd != MS_NO_INDEX)) {
        reject_spec("network namespace descriptor mismatch");
    }
    if (spec.network_fd != MS_NO_INDEX) {
        require_index(spec.network_fd, "invalid network namespace descriptor index");
    }
    if (spec.cgroup_fd != MS_NO_INDEX) {
        require_index(spec.cgroup_fd, "invalid cgroup descriptor index");
    }
    if (spec.rootfs_fd != MS_NO_INDEX) {
        require_index(spec.rootfs_fd, "invalid root filesystem descriptor index");
    }
    for (size_t index = 0; index < spec.fd_count; index++) {
        if (spec.fds[index].kind == MS_FD_PASSED) {
            require_index(spec.fds[index].source, "invalid passed descriptor index");
        }
    }
    for (size_t index = 0; index < spec.rule_count; index++) {
        const struct seccomp_rule *rule = &spec.rules[index];
        if (rule->action > MS_SECCOMP_NOTIFY || rule->action == 4U ||
            (rule->action == MS_SECCOMP_ERRNO && rule->action_data > 4095U) ||
            (rule->action != MS_SECCOMP_ERRNO && rule->action_data != 0)) {
            reject_spec("invalid seccomp rule action");
        }
    }
    if ((spec.seccomp_default == MS_SECCOMP_ERRNO && spec.seccomp_default_data > 4095U) ||
        spec.seccomp_default == 4U || spec.seccomp_default > MS_SECCOMP_NOTIFY) {
        reject_spec("invalid seccomp default action");
    }

    if (is_join_mode()) {
        require_index(spec.join_fd, "invalid join descriptor index");
        if (spec.cgroup_fd == MS_NO_INDEX || spec.rootfs != NULL || spec.rootfs_fd != MS_NO_INDEX ||
            spec.has_rootfs_mount || spec.mount_count != 0 ||
            spec.uid_map_count != 0 || spec.gid_map_count != 0 || spec.hostname != NULL ||
            spec.has_root_adoption || (spec.barriers & MS_BARRIER_AFTER_NAMESPACES) != 0 ||
            spec.network_mode == MS_NETWORK_JOIN || (spec.network_flags & MS_NETWORK_LOOPBACK_UP) != 0) {
            reject_spec("join mode accepts only process-level settings and a cgroup");
        }
    } else {
        unsigned int roots = (spec.rootfs != NULL ? 1U : 0U) +
                             (spec.rootfs_fd != MS_NO_INDEX ? 1U : 0U) +
                             (spec.has_rootfs_mount ? 1U : 0U);
        if (roots != 1U || (spec.rootfs != NULL && !valid_absolute_path(spec.rootfs))) {
            reject_spec("exactly one root filesystem path, descriptor, or mount is required");
        }
        uint32_t required = MS_NS_USER | MS_NS_MOUNT;
        if ((spec.identity_flags & MS_IDENTITY_TRUSTED_NAMESPACE_HOST) == 0) {
            required |= MS_NS_PID;
        }
        if ((spec.namespaces & required) != required) {
            reject_spec("required namespaces are missing");
        }
        if (((spec.namespaces & MS_NS_NET) != 0) != (spec.network_mode == MS_NETWORK_ISOLATED)) {
            reject_spec("the net namespace flag must match the network mode");
        }
        if (spec.hostname != NULL && (spec.namespaces & MS_NS_UTS) == 0) {
            reject_spec("a hostname requires a UTS namespace");
        }
        if (spec.uid_map_count == 0 || spec.gid_map_count == 0) {
            reject_spec("uid and gid maps are required");
        }
        if (!id_is_mapped(spec.uid_maps, spec.uid_map_count, spec.uid) ||
            !id_is_mapped(spec.gid_maps, spec.gid_map_count, spec.gid)) {
            reject_spec("the sandbox identity is not mapped");
        }
        if (spec.has_root_adoption) {
            if (spec.root_adoption > MS_ADOPTION_AUTO ||
                (spec.root_adoption != MS_ADOPTION_NEVER &&
                 (!valid_absolute_path(spec.root_adoption_path) || strcmp(spec.root_adoption_path, "/") == 0))) {
                reject_spec("invalid root adoption");
            }
        }
        if (spec.has_rootfs_mount) {
            require_mount_parameter_indices(&spec.rootfs_mount);
        }
        for (size_t index = 0; index < spec.mount_count; index++) {
            const struct mount_entry *entry = &spec.mounts[index];
            require_mount_parameter_indices(entry);
            if (entry->type == MS_MOUNT_DIRECTORY_FD || entry->type == MS_MOUNT_FILE_FD) {
                require_index(entry->mode, "invalid mount source descriptor index");
            }
            if (entry->type == MS_MOUNT_SYMLINK && (entry->flags != 0 || entry->mode != 0 || entry->size != 0)) {
                reject_spec("symlink entries take no flags");
            }
        }
    }
    if (!spec.has_landlock && (spec.landlock_path_count != 0 || spec.landlock_port_count != 0)) {
        reject_spec("landlock rules require a landlock ruleset");
    }
    if (spec.has_landlock) {
        if ((spec.landlock_fs & ~MS_LANDLOCK_FS_KNOWN) != 0 || (spec.landlock_net & ~MS_LANDLOCK_NET_KNOWN) != 0 ||
            (spec.landlock_scoped & ~MS_LANDLOCK_SCOPE_KNOWN) != 0) {
            reject_spec("unknown landlock access bits");
        }
        if (spec.landlock_fs == 0 && spec.landlock_net == 0 && spec.landlock_scoped == 0) {
            reject_spec("an empty landlock ruleset");
        }
        for (size_t index = 0; index < spec.landlock_path_count; index++) {
            const struct landlock_path *rule = &spec.landlock_paths[index];
            if (rule->access == 0 || (rule->access & ~spec.landlock_fs) != 0 ||
                (rule->flags & ~MS_LANDLOCK_PATH_OPTIONAL) != 0 || !valid_absolute_path(rule->path)) {
                reject_spec("invalid landlock path rule");
            }
        }
        for (size_t index = 0; index < spec.landlock_port_count; index++) {
            const struct landlock_port *rule = &spec.landlock_ports[index];
            if (rule->access == 0 || (rule->access & ~spec.landlock_net) != 0 || rule->port > UINT16_MAX) {
                reject_spec("invalid landlock port rule");
            }
        }
    }
    for (size_t index = 0; index < passed_fd_count; index++) {
        if (!passed_fd_used[index]) {
            reject_protocol("a passed descriptor is not referenced by the specification");
        }
    }
}

static uint32_t to_scmp_action(uint32_t action, uint32_t data)
{
    switch (action) {
    case MS_SECCOMP_KILL_PROCESS: return SCMP_ACT_KILL_PROCESS;
    case MS_SECCOMP_KILL_THREAD: return SCMP_ACT_KILL_THREAD;
    case MS_SECCOMP_TRAP: return SCMP_ACT_TRAP;
    case MS_SECCOMP_ERRNO: return SCMP_ACT_ERRNO(data);
    case MS_SECCOMP_LOG: return SCMP_ACT_LOG;
    case MS_SECCOMP_ALLOW: return SCMP_ACT_ALLOW;
    default: return SCMP_ACT_NOTIFY;
    }
}

static enum scmp_compare to_scmp_operator(uint32_t op)
{
    switch (op) {
    case MS_CMP_EQ: return SCMP_CMP_EQ;
    case MS_CMP_NE: return SCMP_CMP_NE;
    case MS_CMP_LT: return SCMP_CMP_LT;
    case MS_CMP_LE: return SCMP_CMP_LE;
    case MS_CMP_GT: return SCMP_CMP_GT;
    case MS_CMP_GE: return SCMP_CMP_GE;
    default: return SCMP_CMP_MASKED_EQ;
    }
}

static _Noreturn void fail_seccomp(int result, const char *message)
{
    errno = -result;
    fail_with(result == -EOPNOTSUPP || result == -ENOSYS ? MS_FAILURE_UNSUPPORTED : MS_FAILURE_SPEC,
        -result,
        message);
}

static scmp_filter_ctx create_filter(uint32_t default_action)
{
    scmp_filter_ctx context = seccomp_init(default_action);
    if (context == NULL) {
        errno = ENOMEM;
        fail("create seccomp filter");
    }
    int result = seccomp_attr_set(context, SCMP_FLTATR_API_SYSRAWRC, 1U);
    if (result == 0) {
        result = seccomp_attr_set(context, SCMP_FLTATR_ACT_BADARCH, SCMP_ACT_KILL_PROCESS);
    }
    if (result == 0) {
        result = seccomp_attr_set(context, SCMP_FLTATR_CTL_NNP, 1U);
    }
    if (result == 0) {
        result = seccomp_attr_set(context, SCMP_FLTATR_CTL_OPTIMIZE, 2U);
    }
    if (result != 0) {
        fail_seccomp(result, "configure seccomp filter");
    }
    return context;
}

/* Notified syscalls must never include the ones the launcher itself needs to finish. */
static bool notify_forbidden(const char *name)
{
    static const char *const forbidden[] = {
        "close", "execve", "execveat", "exit", "exit_group", "prctl", "rt_sigreturn", "seccomp",
        "sendmsg", "write"
    };
    for (size_t index = 0; index < sizeof(forbidden) / sizeof(forbidden[0]); index++) {
        if (strcmp(name, forbidden[index]) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Compiles the declarative rules with libseccomp for the native architecture
 * only. Any other audit architecture (ia32, x32, arm32 compat) is killed by
 * the BADARCH action, so a compat syscall number can never alias an allowed
 * native one.
 */
static void build_filters(void)
{
    set_stage(MS_STAGE_SECCOMP);
    uint32_t default_action = to_scmp_action(spec.seccomp_default, spec.seccomp_default_data);
    main_filter = create_filter(default_action);
    if ((spec.seccomp_flags & MS_SECCOMP_FLAG_LOG) != 0) {
        int result = seccomp_attr_set(main_filter, SCMP_FLTATR_CTL_LOG, 1U);
        if (result != 0) {
            fail_seccomp(result, "enable seccomp logging");
        }
    }
    bool execve_allowed = default_action == SCMP_ACT_ALLOW;
    for (size_t index = 0; index < spec.rule_count; index++) {
        const struct seccomp_rule *rule = &spec.rules[index];
        int number = seccomp_syscall_resolve_name(rule->name);
        if (number == __NR_SCMP_ERROR || number < 0) {
            if ((rule->flags & MS_SECCOMP_RULE_OPTIONAL) != 0) {
                continue;
            }
            char detail[MS_MAX_DETAIL_BYTES];
            (void)snprintf(detail, sizeof(detail), "unknown seccomp syscall name: %s", rule->name);
            fail_with(MS_FAILURE_SPEC, ENOENT, detail);
        }
        struct scmp_arg_cmp comparisons[MAX_SECCOMP_ARGS];
        for (uint32_t argument = 0; argument < rule->argument_count; argument++) {
            const struct seccomp_argument *source = &rule->arguments[argument];
            bool masked = source->op == MS_CMP_MASKED_EQ;
            comparisons[argument] = (struct scmp_arg_cmp) {
                .arg = source->index,
                .op = to_scmp_operator(source->op),
                .datum_a = masked ? source->mask : source->value,
                .datum_b = masked ? source->value : 0
            };
        }
        uint32_t action = to_scmp_action(rule->action, rule->action_data);
        scmp_filter_ctx target = main_filter;
        if (rule->action == MS_SECCOMP_NOTIFY) {
            if (notify_forbidden(rule->name)) {
                reject_spec("this syscall cannot be delegated to user notification");
            }
            if (notify_filter == NULL) {
                notify_filter = create_filter(SCMP_ACT_ALLOW);
            }
            target = notify_filter;
            if (default_action != SCMP_ACT_ALLOW) {
                int allowed = seccomp_rule_add_exact_array(
                    main_filter, SCMP_ACT_ALLOW, number, rule->argument_count, comparisons);
                if (allowed != 0 && allowed != -EEXIST) {
                    fail_seccomp(allowed, "add seccomp rule");
                }
            }
        } else if (action == default_action) {
            continue;
        }
        int result = seccomp_rule_add_exact_array(target, action, number, rule->argument_count, comparisons);
        if (result != 0) {
            fail_seccomp(result, "add seccomp rule");
        }
        if (strcmp(rule->name, "execve") == 0 && action == SCMP_ACT_ALLOW && rule->argument_count == 0) {
            execve_allowed = true;
        }
    }
    if (!execve_allowed) {
        reject_spec("the seccomp policy must allow execve unconditionally");
    }
}

static void export_filters(const char *format)
{
    int result;
    if (strcmp(format, "pfc") == 0) {
        result = seccomp_export_pfc(main_filter, STDOUT_FILENO);
        if (result == 0 && notify_filter != NULL) {
            static const char separator[] = "#\n# user notification filter\n#\n";
            if (write(STDOUT_FILENO, separator, sizeof(separator) - 1U) != (ssize_t)(sizeof(separator) - 1U)) {
                fail("export seccomp filter");
            }
            result = seccomp_export_pfc(notify_filter, STDOUT_FILENO);
        }
    } else {
        if (notify_filter != NULL) {
            reject_spec("bpf export does not support user notification rules");
        }
        result = seccomp_export_bpf(main_filter, STDOUT_FILENO);
    }
    if (result != 0) {
        fail_seccomp(result, "export seccomp filter");
    }
    _exit(0);
}

static bool device_allowed(dev_t device)
{
    if (major(device) != 1U) {
        return false;
    }
    unsigned int minor_number = minor(device);
    return minor_number == 3U || minor_number == 5U || minor_number == 7U || minor_number == 8U ||
           minor_number == 9U;
}

static bool filesystem_rejected(int64_t type)
{
    static const int64_t rejected[] = {
        PROC_SUPER_MAGIC, NSFS_MAGIC, ANON_INODE_FS_MAGIC, PIDFS_MAGIC, SYSFS_MAGIC,
        CGROUP2_SUPER_MAGIC, CGROUP_SUPER_MAGIC, BPF_FS_MAGIC, SECURITYFS_MAGIC, DEBUGFS_MAGIC,
        TRACEFS_MAGIC
    };
    for (size_t index = 0; index < sizeof(rejected) / sizeof(rejected[0]); index++) {
        if (type == rejected[index]) {
            return true;
        }
    }
    return false;
}

static void check_access(int descriptor, uint32_t access)
{
    int status = fcntl(descriptor, F_GETFL);
    if (status < 0) {
        fail("inspect passed descriptor");
    }
    if ((status & O_PATH) == O_PATH) {
        reject_fd("O_PATH descriptors cannot be exposed");
    }
    int mode = status & O_ACCMODE;
    bool readable = mode == O_RDONLY || mode == O_RDWR;
    bool writable = mode == O_WRONLY || mode == O_RDWR;
    if (((access & MS_ACCESS_READ) != 0 && !readable) || ((access & MS_ACCESS_WRITE) != 0 && !writable)) {
        reject_fd("descriptor access mode does not match the declared access");
    }
}

/*
 * Fail-closed descriptor policy: only data-carrying descriptors (files,
 * pipes, sockets, memfds, and the harmless character devices) are exposed
 * unless the caller marks the entry unsafe. Directories, O_PATH handles,
 * terminals, other devices, and kernel-object filesystems (proc, nsfs,
 * anon inodes, pidfs, sysfs, cgroup, bpf, securityfs, debugfs, tracefs)
 * could otherwise be used to reach outside the sandbox.
 */
static void validate_passed_descriptor(const struct fd_entry *entry)
{
    int descriptor = passed_fds[entry->source];
    check_access(descriptor, entry->access);
    if ((entry->flags & MS_FD_UNSAFE) != 0) {
        return;
    }
    struct stat status;
    struct statfs filesystem;
    if (fstat(descriptor, &status) != 0 || fstatfs(descriptor, &filesystem) != 0) {
        fail("inspect passed descriptor");
    }
    if (S_ISDIR(status.st_mode) || S_ISBLK(status.st_mode) ||
        (S_ISCHR(status.st_mode) && !device_allowed(status.st_rdev)) ||
        filesystem_rejected((int64_t)filesystem.f_type)) {
        reject_fd("descriptor type is not allowed without an unsafe override");
    }
}

static void validate_cgroup_descriptor(int descriptor)
{
    struct stat status;
    struct statfs filesystem;
    if (fstat(descriptor, &status) != 0 || fstatfs(descriptor, &filesystem) != 0) {
        fail("inspect cgroup descriptor");
    }
    if (!S_ISDIR(status.st_mode) || filesystem.f_type != CGROUP2_SUPER_MAGIC) {
        reject_fd("cgroup descriptor is not a cgroup v2 directory");
    }
}

static void validate_network_descriptor(int descriptor)
{
    struct statfs filesystem;
    if (fstatfs(descriptor, &filesystem) != 0) {
        fail("inspect network namespace descriptor");
    }
    if (filesystem.f_type != NSFS_MAGIC || ioctl(descriptor, NS_GET_NSTYPE) != CLONE_NEWNET) {
        reject_fd("network descriptor is not a network namespace");
    }
}

static void validate_operation_directory(int descriptor)
{
    struct stat status;
    if (fstat(descriptor, &status) != 0) {
        fail("inspect operation directory descriptor");
    }
    if (!S_ISDIR(status.st_mode)) {
        reject_fd("operation descriptor is not a directory");
    }
}

static void validate_mount_file(int descriptor)
{
    struct stat status;
    if (fstat(descriptor, &status) != 0) {
        fail("inspect mount file descriptor");
    }
    if (!S_ISREG(status.st_mode)) {
        reject_fd("mount descriptor is not a regular file");
    }
}

static int open_device(uint32_t kind, uint32_t access)
{
    const char *path = kind == MS_FD_NULL ? "/dev/null" : kind == MS_FD_ZERO ? "/dev/zero" : "/dev/full";
    int flags = access == MS_ACCESS_READ ? O_RDONLY : access == MS_ACCESS_WRITE ? O_WRONLY : O_RDWR;
    int descriptor = open(path, flags | O_CLOEXEC | O_NOCTTY | O_NOFOLLOW);
    if (descriptor < 0) {
        fail("open device descriptor");
    }
    struct stat status;
    if (fstat(descriptor, &status) != 0 || !S_ISCHR(status.st_mode) || !device_allowed(status.st_rdev)) {
        errno = ENODEV;
        fail("device descriptor is not the expected character device");
    }
    return descriptor;
}

static void validate_mount_parameter_descriptors(const struct mount_entry *entry)
{
    for (size_t index = 0; index < entry->parameter_count; index++) {
        const struct fs_parameter *parameter = &entry->parameters[index];
        if (parameter->kind == MS_FS_PARAM_DIRECTORY) {
            validate_operation_directory(passed_fds[parameter->directory_fd]);
        }
    }
}

static void prepare_descriptors(void)
{
    set_stage(MS_STAGE_DESCRIPTORS);
    for (size_t index = 0; index < spec.fd_count; index++) {
        struct fd_entry *entry = &spec.fds[index];
        switch (entry->kind) {
        case MS_FD_PASSED:
            validate_passed_descriptor(entry);
            entry->descriptor = passed_fds[entry->source];
            break;
        case MS_FD_NULL:
        case MS_FD_ZERO:
        case MS_FD_FULL:
            entry->descriptor = open_device(entry->kind, entry->access);
            break;
        default:
            break;
        }
    }
    if (spec.cgroup_fd != MS_NO_INDEX) {
        validate_cgroup_descriptor(passed_fds[spec.cgroup_fd]);
    }
    if (spec.network_fd != MS_NO_INDEX) {
        validate_network_descriptor(passed_fds[spec.network_fd]);
    }
    if (spec.rootfs_fd != MS_NO_INDEX) {
        validate_operation_directory(passed_fds[spec.rootfs_fd]);
    }
    for (size_t index = 0; index < spec.mount_count; index++) {
        if (spec.mounts[index].type == MS_MOUNT_DIRECTORY_FD) {
            validate_operation_directory(passed_fds[spec.mounts[index].mode]);
        } else if (spec.mounts[index].type == MS_MOUNT_FILE_FD) {
            validate_mount_file(passed_fds[spec.mounts[index].mode]);
        }
        validate_mount_parameter_descriptors(&spec.mounts[index]);
    }
    if (spec.has_rootfs_mount) {
        validate_mount_parameter_descriptors(&spec.rootfs_mount);
    }
    for (size_t index = 0; index < spec.operation_directory_count; index++) {
        validate_operation_directory(passed_fds[spec.operation_directories[index]]);
    }
}

static bool running_as_root;

static void write_all(int descriptor, const char *value, size_t length, const char *message)
{
    while (length > 0) {
        ssize_t written = write(descriptor, value, length);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            fail(message);
        }
        value += written;
        length -= (size_t)written;
    }
}

static size_t read_file(const char *path, char *buffer, size_t size)
{
    int descriptor = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        fail("open kernel file");
    }
    size_t length = 0;
    while (length < size - 1U) {
        ssize_t count = read(descriptor, buffer + length, size - 1U - length);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            fail("read kernel file");
        }
        if (count == 0) {
            break;
        }
        length += (size_t)count;
    }
    (void)close(descriptor);
    buffer[length] = '\0';
    if (length == size - 1U) {
        errno = EOVERFLOW;
        fail("kernel file too large");
    }
    return length;
}

static void check_privilege(void)
{
    set_stage(MS_STAGE_SPEC);
    running_as_root = geteuid() == 0;
    uint32_t requested = spec.has_privilege ? spec.privilege : MS_PRIVILEGE_AUTO;
    if ((requested == MS_PRIVILEGE_ROOT && !running_as_root) ||
        (requested == MS_PRIVILEGE_ROOTLESS && running_as_root)) {
        errno = EPERM;
        fail("launcher privilege does not match the requested privilege mode");
    }
    char buffer[32];
    (void)read_file("/proc/sys/kernel/cap_last_cap", buffer, sizeof(buffer));
    char *end = NULL;
    unsigned long last = strtoul(buffer, &end, 10);
    if (end == buffer || last > 63UL) {
        errno = EINVAL;
        fail("read last capability");
    }
    capability_last = last;
    if (last < 63UL && (spec.capabilities >> (last + 1UL)) != 0) {
        fail_with(MS_FAILURE_UNSUPPORTED, EINVAL, "capability is not supported by this kernel");
    }
    if (running_as_root) {
        return;
    }
    if (is_join_mode() || spec.network_mode == MS_NETWORK_JOIN) {
        errno = EPERM;
        fail("rootless sandboxes cannot join existing sandboxes or network namespaces");
    }
    if (!rootless_maps_valid(spec.uid_maps, spec.uid_map_count, geteuid()) ||
        !rootless_maps_valid(spec.gid_maps, spec.gid_map_count, getegid())) {
        errno = EPERM;
        fail("rootless sandboxes must map the caller's own uid and gid once, plus non-overlapping subordinate ranges");
    }
}

static void check_namespace_support(void)
{
    static const struct {
        uint32_t flag;
        const char *path;
    } namespaces[] = {
        { MS_NS_USER, "/proc/self/ns/user" }, { MS_NS_MOUNT, "/proc/self/ns/mnt" },
        { MS_NS_PID, "/proc/self/ns/pid" },   { MS_NS_NET, "/proc/self/ns/net" },
        { MS_NS_IPC, "/proc/self/ns/ipc" },   { MS_NS_UTS, "/proc/self/ns/uts" },
        { MS_NS_CGROUP, "/proc/self/ns/cgroup" }, { MS_NS_TIME, "/proc/self/ns/time" }
    };
    set_stage(MS_STAGE_NAMESPACES);
    for (size_t index = 0; index < sizeof(namespaces) / sizeof(namespaces[0]); index++) {
        if ((spec.namespaces & namespaces[index].flag) != 0 && access(namespaces[index].path, F_OK) != 0) {
            fail_with(MS_FAILURE_UNSUPPORTED, ENOSYS, "requested namespace is not supported by this kernel");
        }
    }
}

static void write_process_file(pid_t target, const char *name, const char *value)
{
    char path[64];
    int count = snprintf(path, sizeof(path), "/proc/%ld/%s", (long)target, name);
    if (count <= 0 || (size_t)count >= sizeof(path)) {
        errno = ENAMETOOLONG;
        fail("process path too long");
    }
    int descriptor = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        fail("open id map");
    }
    write_all(descriptor, value, strlen(value), "write id map");
    if (close(descriptor) != 0) {
        fail("write id map");
    }
}

static void format_id_map(const struct id_map *maps, size_t count, char *buffer, size_t size)
{
    size_t used = 0;
    for (size_t index = 0; index < count; index++) {
        int written = snprintf(
            buffer + used,
            size - used,
            "%lu %lu %lu\n",
            (unsigned long)maps[index].inside,
            (unsigned long)maps[index].outside,
            (unsigned long)maps[index].count);
        if (written <= 0 || (size_t)written >= size - used) {
            errno = EOVERFLOW;
            fail("id map too large");
        }
        used += (size_t)written;
    }
}

static bool id_ranges_overlap(uint32_t first, uint32_t first_count, uint32_t second, uint32_t second_count)
{
    return (uint64_t)first < (uint64_t)second + second_count && (uint64_t)second < (uint64_t)first + first_count;
}

/* Mirrors SandboxRootlessIdMaps.Validate; subordinate authorization is left to the setuid helpers. */
static bool rootless_maps_valid(const struct id_map *maps, size_t count, uint32_t caller)
{
    size_t caller_entries = 0;
    for (size_t index = 0; index < count; index++) {
        if (maps[index].outside == 0) {
            return false;
        }
        uint64_t end = (uint64_t)maps[index].outside + maps[index].count;
        if (maps[index].outside <= caller && caller < end) {
            if (maps[index].outside != caller || maps[index].count != 1) {
                return false;
            }
            caller_entries++;
        }
        for (size_t other = index + 1; other < count; other++) {
            if (id_ranges_overlap(maps[index].outside, maps[index].count, maps[other].outside, maps[other].count) ||
                id_ranges_overlap(maps[index].inside, maps[index].count, maps[other].inside, maps[other].count)) {
                return false;
            }
        }
    }
    return caller_entries == 1;
}

static void run_id_map_helper(const char *helper, pid_t target, const struct id_map *maps, size_t count)
{
    struct stat info;
    if (stat(helper, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 ||
        (info.st_mode & S_ISUID) == 0 || (info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        errno = EPERM;
        fail("the id mapping helper is missing or is not a root-owned setuid executable");
    }
    char arguments[2U + MAX_ID_MAPS * 3U][24];
    char *argv[2U + MAX_ID_MAPS * 3U + 1U];
    size_t used = 0;
    argv[used++] = (char *)helper;
    snprintf(arguments[0], sizeof(arguments[0]), "%ld", (long)target);
    argv[used++] = arguments[0];
    for (size_t index = 0; index < count; index++) {
        const uint32_t values[3] = { maps[index].inside, maps[index].outside, maps[index].count };
        for (size_t field = 0; field < 3; field++) {
            char *slot = arguments[1U + index * 3U + field];
            snprintf(slot, sizeof(arguments[0]), "%lu", (unsigned long)values[field]);
            argv[used++] = slot;
        }
    }
    argv[used] = NULL;
    pid_t child = fork();
    if (child < 0) {
        fail("fork id mapping helper");
    }
    if (child == 0) {
        char *environment[] = { NULL };
        execve(helper, argv, environment);
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            fail("wait for id mapping helper");
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        errno = EPERM;
        fail("the id mapping helper rejected the requested ranges");
    }
}

static void verify_installed_map(pid_t target, const char *name, const struct id_map *maps, size_t count)
{
    char path[64];
    char actual[MAX_ID_MAPS * 80U];
    snprintf(path, sizeof(path), "/proc/%ld/%s", (long)target, name);
    size_t length = read_file(path, actual, sizeof(actual) - 1U);
    actual[length] = '\0';
    char *cursor = actual;
    for (size_t index = 0; index < count; index++) {
        unsigned long values[3];
        for (size_t field = 0; field < 3; field++) {
            char *next = NULL;
            values[field] = strtoul(cursor, &next, 10);
            if (next == cursor) {
                errno = EPROTO;
                fail("installed id map is malformed");
            }
            cursor = next;
        }
        if (values[0] != maps[index].inside || values[1] != maps[index].outside || values[2] != maps[index].count) {
            errno = EPROTO;
            fail("installed id map differs from the requested map");
        }
    }
    while (*cursor == '\n' || *cursor == ' ') {
        cursor++;
    }
    if (*cursor != '\0') {
        errno = EPROTO;
        fail("installed id map has unexpected entries");
    }
}

/*
 * Must run in the parent user namespace: the kernel checks the opener's
 * credentials, and a process that has already unshared holds credentials
 * belonging to the new namespace, which has no authority over its parent.
 */
static void map_user_namespace(pid_t target)
{
    set_stage(MS_STAGE_ID_MAP);
    char mapping[MAX_ID_MAPS * 40U];
    if ((spec.identity_flags & MS_IDENTITY_TRUSTED_NAMESPACE_HOST) == 0) {
        write_process_file(target, "setgroups", "deny");
    }
    if (running_as_root || (spec.uid_map_count == 1 && spec.gid_map_count == 1)) {
        format_id_map(spec.uid_maps, spec.uid_map_count, mapping, sizeof(mapping));
        write_process_file(target, "uid_map", mapping);
        format_id_map(spec.gid_maps, spec.gid_map_count, mapping, sizeof(mapping));
        write_process_file(target, "gid_map", mapping);
        return;
    }
    run_id_map_helper("/usr/bin/newuidmap", target, spec.uid_maps, spec.uid_map_count);
    run_id_map_helper("/usr/bin/newgidmap", target, spec.gid_maps, spec.gid_map_count);
    verify_installed_map(target, "uid_map", spec.uid_maps, spec.uid_map_count);
    verify_installed_map(target, "gid_map", spec.gid_maps, spec.gid_map_count);
}

static int open_in_root(int root, const char *path, int flags)
{
    struct open_how how = {
        .flags = (uint64_t)(unsigned int)(flags | O_CLOEXEC),
        .resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS
    };
    long descriptor;
    do {
        descriptor = syscall(SYS_openat2, root, path, &how, sizeof(how));
    } while (descriptor < 0 && errno == EAGAIN);
    return (int)descriptor;
}

enum target_kind { TARGET_DIRECTORY, TARGET_FILE };

/*
 * Resolves a sandbox path beneath the new root, creating missing components.
 * Every lookup is confined with RESOLVE_IN_ROOT, so symlinks inside the image
 * (for example var/run -> ../run) resolve within the rootfs and can never
 * reach a host path.
 */
static int ensure_target(int root, const char *path, enum target_kind kind)
{
    int descriptor = open_in_root(root, path, O_PATH);
    if (descriptor < 0) {
        if (errno != ENOENT) {
            fail("resolve sandbox path");
        }
        char prefix[MAX_STRING + 1U];
        size_t length = strlen(path);
        size_t start = 1;
        int parent = open_in_root(root, "/", O_PATH | O_DIRECTORY);
        if (parent < 0) {
            fail("resolve sandbox root");
        }
        size_t components = 0;
        while (start <= length) {
            const char *slash = strchr(path + start, '/');
            size_t end = slash == NULL ? length : (size_t)(slash - path);
            bool last = slash == NULL;
            if (++components > MAX_PATH_COMPONENTS) {
                errno = ENAMETOOLONG;
                fail("sandbox path has too many components");
            }
            memcpy(prefix, path, end);
            prefix[end] = '\0';
            int next = open_in_root(root, prefix, O_PATH);
            if (next < 0 && errno == ENOENT) {
                const char *name = path + start;
                char component[NAME_MAX + 1];
                memcpy(component, name, end - start);
                component[end - start] = '\0';
                if (last && kind == TARGET_FILE) {
                    int created = openat(parent, component, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
                    if (created < 0) {
                        fail("create sandbox mount point");
                    }
                    (void)close(created);
                } else if (mkdirat(parent, component, 0755) != 0) {
                    fail("create sandbox directory");
                }
                next = open_in_root(root, prefix, O_PATH);
            }
            if (next < 0) {
                fail("resolve sandbox path");
            }
            (void)close(parent);
            parent = next;
            start = end + 1U;
        }
        descriptor = parent;
    }
    struct stat status;
    if (fstat(descriptor, &status) != 0) {
        fail("inspect sandbox path");
    }
    if ((kind == TARGET_DIRECTORY) != S_ISDIR(status.st_mode)) {
        errno = kind == TARGET_DIRECTORY ? ENOTDIR : EISDIR;
        fail("sandbox mount point has the wrong type");
    }
    return descriptor;
}

static void descriptor_path(int descriptor, char *buffer, size_t size)
{
    int count = snprintf(buffer, size, "/proc/self/fd/%d", descriptor);
    if (count <= 0 || (size_t)count >= size) {
        errno = ENAMETOOLONG;
        fail("descriptor path too long");
    }
}

static unsigned long mount_flags(uint32_t flags)
{
    unsigned long result = 0;
    if ((flags & MS_MOUNT_READONLY) != 0) {
        result |= MS_RDONLY;
    }
    if ((flags & MS_MOUNT_NOSUID) != 0) {
        result |= MS_NOSUID;
    }
    if ((flags & MS_MOUNT_NODEV) != 0) {
        result |= MS_NODEV;
    }
    if ((flags & MS_MOUNT_NOEXEC) != 0) {
        result |= MS_NOEXEC;
    }
    return result;
}

static uint64_t mount_attributes(uint32_t flags)
{
    uint64_t result = 0;
    if ((flags & MS_MOUNT_READONLY) != 0) result |= MOUNT_ATTR_RDONLY;
    if ((flags & MS_MOUNT_NOSUID) != 0) result |= MOUNT_ATTR_NOSUID;
    if ((flags & MS_MOUNT_NODEV) != 0) result |= MOUNT_ATTR_NODEV;
    if ((flags & MS_MOUNT_NOEXEC) != 0) result |= MOUNT_ATTR_NOEXEC;
    return result;
}

static bool has_directory_parameters(const struct mount_entry *entry)
{
    for (size_t index = 0; index < entry->parameter_count; index++) {
        if (entry->parameters[index].kind == MS_FS_PARAM_DIRECTORY) {
            return true;
        }
    }
    return false;
}

static int create_filesystem_mount(const struct mount_entry *entry)
{
    int context = (int)syscall(SYS_fsopen, entry->fs_type, FSOPEN_CLOEXEC);
    if (context < 0) {
        if (errno == ENOSYS || errno == ENODEV) {
            fail_with(MS_FAILURE_UNSUPPORTED, errno, "open filesystem context");
        }
        fail("open filesystem context");
    }
    if (entry->source[0] != '\0' &&
        syscall(SYS_fsconfig, context, FSCONFIG_SET_STRING, "source", entry->source, 0) != 0) {
        fail("set filesystem source");
    }
    for (size_t index = 0; index < entry->parameter_count; index++) {
        const struct fs_parameter *parameter = &entry->parameters[index];
        int command = parameter->kind == MS_FS_PARAM_FLAG ? FSCONFIG_SET_FLAG
            : parameter->kind == MS_FS_PARAM_DIRECTORY ? FSCONFIG_SET_FD : FSCONFIG_SET_STRING;
        const char *value = parameter->kind == MS_FS_PARAM_STRING ? parameter->value : NULL;
        int auxiliary = parameter->kind == MS_FS_PARAM_DIRECTORY ? passed_fds[parameter->directory_fd] : 0;
        if (syscall(SYS_fsconfig, context, command, parameter->key, value, auxiliary) != 0) {
            fail("set filesystem parameter");
        }
    }
    if (syscall(SYS_fsconfig, context, FSCONFIG_CMD_CREATE, NULL, NULL, 0) != 0) {
        fail("create filesystem superblock");
    }
    int mounted = (int)syscall(SYS_fsmount, context, FSMOUNT_CLOEXEC, mount_attributes(entry->flags));
    if (mounted < 0) {
        fail("mount filesystem");
    }
    (void)close(context);
    return mounted;
}

/*
 * Remounts a bind mount with extra restrictions. Inside a user namespace the
 * kernel locks the flags inherited from the source mount, so they are carried
 * over explicitly or the remount would be refused.
 */
static void restrict_bind_mount(int descriptor, unsigned long flags)
{
    struct statvfs status;
    if (fstatvfs(descriptor, &status) != 0) {
        fail("inspect bind mount");
    }
    unsigned long locked = 0;
    if ((status.f_flag & ST_RDONLY) != 0) locked |= MS_RDONLY;
    if ((status.f_flag & ST_NOSUID) != 0) locked |= MS_NOSUID;
    if ((status.f_flag & ST_NODEV) != 0) locked |= MS_NODEV;
    if ((status.f_flag & ST_NOEXEC) != 0) locked |= MS_NOEXEC;
    if ((status.f_flag & ST_NOATIME) != 0) locked |= MS_NOATIME;
    if ((status.f_flag & ST_NODIRATIME) != 0) locked |= MS_NODIRATIME;
    if ((status.f_flag & ST_RELATIME) != 0) locked |= MS_RELATIME;
    char path[64];
    descriptor_path(descriptor, path, sizeof(path));
    if (mount(NULL, path, NULL, MS_REMOUNT | MS_BIND | locked | flags, NULL) != 0) {
        fail("restrict bind mount");
    }
}

static void mount_tmpfs(int target, const struct mount_entry *entry, unsigned long flags)
{
    char options[64];
    int count = snprintf(
        options,
        sizeof(options),
        "mode=%o,size=%llu",
        entry->mode,
        (unsigned long long)entry->size);
    if (count <= 0 || (size_t)count >= sizeof(options)) {
        errno = EOVERFLOW;
        fail("tmpfs options too long");
    }
    char path[64];
    descriptor_path(target, path, sizeof(path));
    if (mount("tmpfs", path, "tmpfs", flags, options) != 0) {
        fail("mount tmpfs");
    }
}

/* A minimal /dev: the five harmless devices bound from the host plus fd links. */
static void populate_devices(int directory)
{
    static const char *const devices[] = { "null", "zero", "full", "random", "urandom" };
    for (size_t index = 0; index < sizeof(devices) / sizeof(devices[0]); index++) {
        int created = openat(directory, devices[index], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0666);
        if (created < 0) {
            fail("create device node mount point");
        }
        (void)close(created);
        int node = openat(directory, devices[index], O_PATH | O_CLOEXEC | O_NOFOLLOW);
        if (node < 0) {
            fail("open device node mount point");
        }
        char host[32];
        char path[64];
        (void)snprintf(host, sizeof(host), "/dev/%s", devices[index]);
        descriptor_path(node, path, sizeof(path));
        if (mount(host, path, NULL, MS_BIND, NULL) != 0) {
            fail("bind device node");
        }
        (void)close(node);
    }
    static const struct {
        const char *name;
        const char *target;
    } links[] = {
        { "fd", "/proc/self/fd" },
        { "stdin", "/proc/self/fd/0" },
        { "stdout", "/proc/self/fd/1" },
        { "stderr", "/proc/self/fd/2" }
    };
    for (size_t index = 0; index < sizeof(links) / sizeof(links[0]); index++) {
        if (symlinkat(links[index].target, directory, links[index].name) != 0) {
            fail("create device link");
        }
    }
}

static void split_parent(const char *path, char *parent, size_t size, const char **name)
{
    const char *slash = strrchr(path, '/');
    size_t length = (size_t)(slash - path);
    if (length + 1U > size) {
        errno = ENAMETOOLONG;
        fail("sandbox path too long");
    }
    if (length == 0) {
        parent[0] = '/';
        parent[1] = '\0';
    } else {
        memcpy(parent, path, length);
        parent[length] = '\0';
    }
    *name = slash + 1;
}

static void create_symlink(int root, const struct mount_entry *entry)
{
    char parent_path[MAX_STRING + 1U];
    const char *name;
    split_parent(entry->target, parent_path, sizeof(parent_path), &name);
    int parent = ensure_target(root, parent_path, TARGET_DIRECTORY);
    if (symlinkat(entry->source, parent, name) != 0) {
        if (errno != EEXIST) {
            fail("create sandbox symlink");
        }
        char existing[MAX_STRING + 1U];
        ssize_t length = readlinkat(parent, name, existing, sizeof(existing) - 1U);
        if (length < 0 || (size_t)length != strlen(entry->source) ||
            memcmp(existing, entry->source, (size_t)length) != 0) {
            errno = EEXIST;
            fail("sandbox symlink target conflicts with the image");
        }
    }
    (void)close(parent);
}

static void apply_mount(int root, const struct mount_entry *entry)
{
    unsigned long flags = mount_flags(entry->flags);
    char path[64];
    int target;
    switch (entry->type) {
    case MS_MOUNT_TMPFS:
        target = ensure_target(root, entry->target, TARGET_DIRECTORY);
        mount_tmpfs(target, entry, flags);
        break;
    case MS_MOUNT_DEVICES:
        target = ensure_target(root, entry->target, TARGET_DIRECTORY);
        mount_tmpfs(target, entry, flags & ~(unsigned long)MS_RDONLY);
        (void)close(target);
        target = ensure_target(root, entry->target, TARGET_DIRECTORY);
        populate_devices(target);
        if ((flags & MS_RDONLY) != 0) {
            descriptor_path(target, path, sizeof(path));
            if (mount(NULL, path, NULL, MS_REMOUNT | (flags & ~(unsigned long)MS_NODEV), NULL) != 0) {
                fail("remount devices read-only");
            }
        }
        break;
    case MS_MOUNT_PROC:
        /* Mounted before pivot_root, while a fully visible proc still exists (mount_too_revealing). */
        target = ensure_target(root, entry->target, TARGET_DIRECTORY);
        descriptor_path(target, path, sizeof(path));
        if (mount("proc", path, "proc", flags, NULL) != 0) {
            fail("mount proc");
        }
        break;
    case MS_MOUNT_BIND: {
        int source = open(entry->source, O_PATH | O_CLOEXEC);
        struct stat status;
        if (source < 0 || fstat(source, &status) != 0) {
            fail("open bind source");
        }
        target = ensure_target(root, entry->target, S_ISDIR(status.st_mode) ? TARGET_DIRECTORY : TARGET_FILE);
        char source_path[64];
        descriptor_path(source, source_path, sizeof(source_path));
        descriptor_path(target, path, sizeof(path));
        unsigned long bind = MS_BIND | ((entry->flags & MS_MOUNT_RECURSIVE) != 0 ? (unsigned long)MS_REC : 0UL);
        if (mount(source_path, path, NULL, bind, NULL) != 0) {
            fail("bind mount");
        }
        (void)close(source);
        if (flags != 0) {
            (void)close(target);
            target = ensure_target(root, entry->target, S_ISDIR(status.st_mode) ? TARGET_DIRECTORY : TARGET_FILE);
            restrict_bind_mount(target, flags);
        }
        break;
    }
    case MS_MOUNT_FILESYSTEM: {
        target = ensure_target(root, entry->target, TARGET_DIRECTORY);
        int mounted = entry->tree_fd >= 0 ? entry->tree_fd : create_filesystem_mount(entry);
        if (syscall(SYS_move_mount, mounted, "", target, "",
                    MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) != 0) {
            fail("move filesystem mount");
        }
        (void)close(mounted);
        break;
    }
    case MS_MOUNT_DIRECTORY_FD:
    case MS_MOUNT_FILE_FD: {
        enum target_kind kind = entry->type == MS_MOUNT_DIRECTORY_FD ? TARGET_DIRECTORY : TARGET_FILE;
        target = ensure_target(root, entry->target, kind);
        if (syscall(SYS_move_mount, entry->tree_fd, "", target, "",
                    MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) != 0) {
            fail("attach descriptor mount");
        }
        (void)close(entry->tree_fd);
        if (flags != 0) {
            (void)close(target);
            target = ensure_target(root, entry->target, kind);
            restrict_bind_mount(target, flags);
        }
        break;
    }
    default:
        create_symlink(root, entry);
        return;
    }
    (void)close(target);
}

static bool root_is_parentless(void)
{
    static char mountinfo[1 << 20];
    (void)read_file("/proc/self/mountinfo", mountinfo, sizeof(mountinfo));
    for (char *line = mountinfo; line != NULL && *line != '\0';) {
        char *next = strchr(line, '\n');
        if (next != NULL) {
            *next++ = '\0';
        }
        unsigned long id = 0;
        unsigned long parent = 0;
        char mount_point[8];
        if (sscanf(line, "%lu %lu %*s %*s %7s", &id, &parent, mount_point) == 3 &&
            strcmp(mount_point, "/") == 0 && id == parent) {
            return true;
        }
        line = next;
    }
    return false;
}

/*
 * pivot_root(2) refuses to move a caller whose current root is the kernel's
 * initial rootfs (its mount is its own parent): mnt_has_parent() fails on
 * the CALLER'S root, however new_root is prepared. chroot(".") does not help
 * either because the cached root dentry never crosses a newly stacked mount.
 * The only way to give the current root a parent is to bind the whole tree
 * onto a fresh subdirectory (a real path lookup crosses the new mount) and
 * chroot into that path. The adoption directory is consumer policy.
 */
static void adopt_root_if_needed(void)
{
    if (!spec.has_root_adoption || spec.root_adoption == MS_ADOPTION_NEVER ||
        (spec.root_adoption == MS_ADOPTION_AUTO && !root_is_parentless())) {
        return;
    }
    const char *path = spec.root_adoption_path;
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        fail("create root-adoption mount point");
    }
    if (mount("/", path, NULL, MS_BIND | MS_REC, NULL) != 0) {
        fail("adopt current root mount");
    }
    if (chdir(path) != 0 || chroot(".") != 0 || chdir("/") != 0) {
        fail("chroot into adopted root");
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        fail("isolate adopted root");
    }
}

static void prepare_root(void)
{
    report_stage(MS_STAGE_ROOTFS);
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        fail("make mounts private");
    }
    adopt_root_if_needed();
    int root;
    if (spec.has_rootfs_mount && spec.rootfs_mount.tree_fd >= 0) {
        root = spec.rootfs_mount.tree_fd;
        if (syscall(SYS_move_mount, root, "", AT_FDCWD, "/", MOVE_MOUNT_F_EMPTY_PATH) != 0) {
            fail("attach root filesystem mount");
        }
    } else if (spec.has_rootfs_mount) {
        int mounted = create_filesystem_mount(&spec.rootfs_mount);
        char mountpoint[64];
        int written = snprintf(mountpoint, sizeof(mountpoint), ".mauve-sandbox-root-%ld", (long)getpid());
        if (written <= 0 || (size_t)written >= sizeof(mountpoint)) {
            errno = ENAMETOOLONG;
            fail("root mount point too long");
        }
        if (mkdir(mountpoint, 0700) != 0 && errno != EEXIST) {
            fail("create root mount point");
        }
        if (syscall(SYS_move_mount, mounted, "", AT_FDCWD, mountpoint, MOVE_MOUNT_F_EMPTY_PATH) != 0) {
            fail("move root filesystem mount");
        }
        (void)close(mounted);
        root = open(mountpoint, O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (root < 0) {
            fail("open mounted rootfs");
        }
    } else if (spec.rootfs_fd != MS_NO_INDEX) {
        root = root_tree_fd;
        if (root < 0 || syscall(SYS_move_mount, root, "", AT_FDCWD, "/", MOVE_MOUNT_F_EMPTY_PATH) != 0) {
            fail("attach root filesystem descriptor");
        }
    } else {
        char root_path[PATH_MAX];
        if (realpath(spec.rootfs, root_path) == NULL) {
            fail("resolve rootfs");
        }
        struct stat status;
        if (lstat(root_path, &status) != 0 || !S_ISDIR(status.st_mode)) {
            errno = ENOTDIR;
            fail("rootfs is not a directory");
        }
        if (mount(root_path, root_path, NULL, MS_BIND | MS_REC, NULL) != 0) {
            fail("bind rootfs");
        }
        /*
         * A lookup of "/" starts at the cached root dentry and never crosses the
         * bind just stacked on it; ".." at the process root does cross mounts.
         */
        const char *open_path = strcmp(root_path, "/") == 0 ? "/.." : root_path;
        root = open(open_path, O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (root < 0) {
            fail("open rootfs");
        }
    }

    report_stage(MS_STAGE_MOUNTS);
    for (size_t index = 0; index < spec.mount_count; index++) {
        apply_mount(root, &spec.mounts[index]);
    }
    if (!spec.has_rootfs_mount && spec.rootfs_flags != 0) {
        restrict_bind_mount(root, mount_flags(spec.rootfs_flags));
    }

    set_stage(MS_STAGE_ROOTFS);
    if (fchdir(root) != 0 || syscall(SYS_pivot_root, ".", ".") != 0 ||
        umount2(".", MNT_DETACH) != 0 || chdir("/") != 0) {
        fail("pivot_root");
    }
    (void)close(root);
}

static void configure_host_identity(void)
{
    set_stage(MS_STAGE_HOST_SETUP);
    if (spec.hostname != NULL && sethostname(spec.hostname, strlen(spec.hostname)) != 0) {
        fail("set hostname");
    }
    if ((spec.network_flags & MS_NETWORK_LOOPBACK_UP) != 0) {
        int socket_descriptor = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        struct ifreq request;
        memset(&request, 0, sizeof(request));
        memcpy(request.ifr_name, "lo", 3);
        if (socket_descriptor < 0 || ioctl(socket_descriptor, SIOCGIFFLAGS, &request) != 0) {
            fail("inspect loopback");
        }
        request.ifr_flags = (short)(request.ifr_flags | IFF_UP);
        if (ioctl(socket_descriptor, SIOCSIFFLAGS, &request) != 0) {
            fail("bring loopback up");
        }
        (void)close(socket_descriptor);
    }
}

static void apply_rlimits(void)
{
    set_stage(MS_STAGE_RLIMITS);
    for (size_t index = 0; index < spec.rlimit_count; index++) {
        struct rlimit limit = {
            .rlim_cur = spec.rlimits[index].soft == UINT64_MAX ? RLIM_INFINITY : (rlim_t)spec.rlimits[index].soft,
            .rlim_max = spec.rlimits[index].hard == UINT64_MAX ? RLIM_INFINITY : (rlim_t)spec.rlimits[index].hard
        };
        if (syscall(SYS_prlimit64, 0, spec.rlimits[index].resource, &limit, NULL) != 0) {
            fail("set resource limit");
        }
    }
}

/*
 * Reduces the bounding set to the requested capabilities, switches to the
 * sandbox identity, and keeps exactly the requested set (raised as ambient
 * capabilities when asked, so a non-root workload retains them across exec).
 */
static void apply_identity(void)
{
    report_stage(MS_STAGE_IDENTITY);
    for (unsigned long capability = 0; capability <= capability_last; capability++) {
        if ((spec.capabilities & (UINT64_C(1) << capability)) == 0 &&
            prctl(PR_CAPBSET_DROP, capability, 0UL, 0UL, 0UL) != 0) {
            fail("drop capability bounding set");
        }
    }
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0UL, 0UL, 0UL) != 0 ||
        prctl(PR_SET_KEEPCAPS, 1UL, 0UL, 0UL, 0UL) != 0) {
        fail("clear ambient capabilities");
    }
    if (setresgid(spec.gid, spec.gid, spec.gid) != 0 || setresuid(spec.uid, spec.uid, spec.uid) != 0) {
        fail("switch identity");
    }
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct data[2];
    memset(data, 0, sizeof(data));
    bool ambient = (spec.capability_flags & MS_CAPABILITIES_AMBIENT) != 0;
    for (unsigned int word = 0; word < 2U; word++) {
        uint32_t bits = (uint32_t)(spec.capabilities >> (32U * word));
        data[word].effective = bits;
        data[word].permitted = bits;
        data[word].inheritable = ambient ? bits : 0U;
    }
    if (syscall(SYS_capset, &header, data) != 0) {
        fail("set capabilities");
    }
    if (ambient) {
        for (unsigned long capability = 0; capability <= capability_last; capability++) {
            if ((spec.capabilities & (UINT64_C(1) << capability)) != 0 &&
                prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, capability, 0UL, 0UL) != 0) {
                fail("raise ambient capability");
            }
        }
    }
    if (spec.lifetime == MS_LIFETIME_SUPERVISED || is_join_mode()) {
        /* Credential changes clear the parent-death signal, so it is set afterwards. */
        if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL) != 0) {
            fail("set parent death signal");
        }
    }
}

static int move_above(int descriptor, int minimum)
{
    int moved = fcntl(descriptor, F_DUPFD_CLOEXEC, minimum);
    if (moved < 0) {
        fail("relocate descriptor");
    }
    (void)close(descriptor);
    return moved;
}

/*
 * Builds the workload's descriptor table exactly as described: every
 * described source is first copied above the highest target, everything is
 * marked close-on-exec, and each target is then installed with dup2 (which
 * clears close-on-exec on the target only). The control socket and status
 * pipe stay close-on-exec, so nothing undescribed survives exec.
 */
static void arrange_descriptors(void)
{
    report_stage(MS_STAGE_FD_ARRANGEMENT);
    for (size_t index = 0; index < spec.fd_count; index++) {
        struct fd_entry *entry = &spec.fds[index];
        if (entry->kind != MS_FD_SANDBOX_PATH) {
            continue;
        }
        int flags = entry->access == MS_ACCESS_READ ? O_RDONLY : entry->access == MS_ACCESS_WRITE ? O_WRONLY : O_RDWR;
        entry->descriptor = open(entry->path, flags | (int)entry->open_flags | O_CLOEXEC | O_NOCTTY, (mode_t)entry->mode);
        if (entry->descriptor < 0) {
            fail("open sandbox path descriptor");
        }
    }
    int minimum = 3;
    for (size_t index = 0; index < spec.fd_count; index++) {
        if ((int)spec.fds[index].target >= minimum) {
            minimum = (int)spec.fds[index].target + 1;
        }
    }
    control_fd = move_above(control_fd, minimum);
    status_fd = move_above(status_fd, minimum);
    int sources[MAX_FDS];
    for (size_t index = 0; index < spec.fd_count; index++) {
        sources[index] = -1;
        if (spec.fds[index].descriptor >= 0) {
            sources[index] = fcntl(spec.fds[index].descriptor, F_DUPFD_CLOEXEC, minimum);
            if (sources[index] < 0) {
                fail("relocate descriptor");
            }
        }
    }
    stderr_available = false;
    if (syscall(SYS_close_range, 0U, UINT_MAX, CLOSE_RANGE_CLOEXEC) != 0) {
        fail("mark descriptors close-on-exec");
    }
    for (size_t index = 0; index < spec.fd_count; index++) {
        if (sources[index] >= 0 && dup2(sources[index], (int)spec.fds[index].target) < 0) {
            fail("install descriptor");
        }
    }
}

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif

#define LANDLOCK_CREATE_RULESET_VERSION_FLAG 1U
#define LANDLOCK_RULE_PATH_BENEATH_TYPE 1
#define LANDLOCK_RULE_NET_PORT_TYPE 2
/* Execute, write file, read file, truncate and device ioctl apply to non-directories. */
#define LANDLOCK_FILE_ACCESS (UINT64_C(1) | UINT64_C(2) | UINT64_C(4) | (UINT64_C(1) << 14) | (UINT64_C(1) << 15))

struct ms_landlock_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

struct ms_landlock_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

struct ms_landlock_net_port_attr {
    uint64_t allowed_access;
    uint64_t port;
};

static uint64_t landlock_supported_fs(long abi)
{
    uint64_t mask = abi >= 1 ? UINT64_C(0x1fff) : 0U;
    if (abi >= 2) {
        mask |= UINT64_C(1) << 13;
    }
    if (abi >= 3) {
        mask |= UINT64_C(1) << 14;
    }
    if (abi >= 5) {
        mask |= UINT64_C(1) << 15;
    }
    return mask;
}

/*
 * Fails closed before any namespace or privilege change when the kernel's
 * Landlock ABI cannot enforce every requested right (FEAT-20-014).
 */
static void check_landlock_support(void)
{
    if (!spec.has_landlock) {
        return;
    }
    set_stage(MS_STAGE_LANDLOCK);
    long abi = syscall(SYS_landlock_create_ruleset, NULL, (size_t)0, LANDLOCK_CREATE_RULESET_VERSION_FLAG);
    if (abi < 1) {
        fail_with(MS_FAILURE_UNSUPPORTED, errno, "landlock is not enabled by this kernel");
    }
    if ((spec.landlock_fs & ~landlock_supported_fs(abi)) != 0) {
        fail_with(MS_FAILURE_UNSUPPORTED, EOPNOTSUPP, "landlock filesystem rights exceed the kernel ABI");
    }
    if (spec.landlock_net != 0 && abi < 4) {
        fail_with(MS_FAILURE_UNSUPPORTED, EOPNOTSUPP, "landlock network rules require landlock ABI 4");
    }
    if (spec.landlock_scoped != 0 && abi < 6) {
        fail_with(MS_FAILURE_UNSUPPORTED, EOPNOTSUPP, "landlock scopes require landlock ABI 6");
    }
}

static void apply_landlock(void)
{
    if (!spec.has_landlock) {
        return;
    }
    report_stage(MS_STAGE_LANDLOCK);
    struct ms_landlock_ruleset_attr attributes = {
        .handled_access_fs = spec.landlock_fs,
        .handled_access_net = spec.landlock_net,
        .scoped = spec.landlock_scoped,
    };
    size_t size = spec.landlock_scoped != 0 ? sizeof(attributes)
                  : spec.landlock_net != 0  ? offsetof(struct ms_landlock_ruleset_attr, scoped)
                                            : offsetof(struct ms_landlock_ruleset_attr, handled_access_net);
    int ruleset = (int)syscall(SYS_landlock_create_ruleset, &attributes, size, 0U);
    if (ruleset < 0) {
        fail("create landlock ruleset");
    }
    for (size_t index = 0; index < spec.landlock_path_count; index++) {
        const struct landlock_path *rule = &spec.landlock_paths[index];
        int parent = open(rule->path, O_PATH | O_CLOEXEC);
        if (parent < 0) {
            if (errno == ENOENT && (rule->flags & MS_LANDLOCK_PATH_OPTIONAL) != 0) {
                continue;
            }
            fail("open landlock path");
        }
        struct stat status;
        if (fstat(parent, &status) != 0) {
            fail("inspect landlock path");
        }
        uint64_t access = S_ISDIR(status.st_mode) ? rule->access : rule->access & LANDLOCK_FILE_ACCESS;
        if (access != 0) {
            struct ms_landlock_path_beneath_attr beneath = { .allowed_access = access, .parent_fd = parent };
            if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH_TYPE, &beneath, 0U) != 0) {
                fail("add landlock path rule");
            }
        }
        (void)close(parent);
    }
    for (size_t index = 0; index < spec.landlock_port_count; index++) {
        struct ms_landlock_net_port_attr port = {
            .allowed_access = spec.landlock_ports[index].access,
            .port = spec.landlock_ports[index].port,
        };
        if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_NET_PORT_TYPE, &port, 0U) != 0) {
            fail("add landlock port rule");
        }
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) {
        fail("set no new privileges");
    }
    if (syscall(SYS_landlock_restrict_self, ruleset, 0U) != 0) {
        fail("restrict landlock");
    }
    (void)close(ruleset);
}

extern char **environ;

static void load_filters_and_exec(void)
{
    environ = (char **)(uintptr_t)spec.environment;
    apply_landlock();
    report_stage(MS_STAGE_SECCOMP);
    if (notify_filter != NULL) {
        int result = seccomp_load(notify_filter);
        if (result != 0) {
            fail_seccomp(result, "load notification filter");
        }
        int listener = seccomp_notify_fd(notify_filter);
        if (listener < 0 || !send_message(MS_MSG_SECCOMP_NOTIFY_FD, NULL, 0, NULL, 0, &listener, 1)) {
            fail("send seccomp notification descriptor");
        }
        (void)close(listener);
    }
    int result = seccomp_load(main_filter);
    if (result != 0) {
        fail_seccomp(result, "load seccomp filter");
    }
    set_stage(MS_STAGE_EXEC);
    char *const *arguments = (char *const *)(uintptr_t)spec.arguments;
    if ((spec.executable_flags & MS_EXECUTABLE_PATH_SEARCH) != 0) {
        execvp(spec.executable, arguments);
    } else {
        execv(spec.executable, arguments);
    }
    fail("exec");
}

static void wait_for_go(int descriptor)
{
    char token;
    ssize_t count;
    do {
        count = read(descriptor, &token, sizeof(token));
    } while (count < 0 && errno == EINTR);
    (void)close(descriptor);
    if (count != (ssize_t)sizeof(token)) {
        errno = EPIPE;
        fail("supervisor did not release the workload");
    }
}

static void finish_confinement(void)
{
    apply_rlimits();
    apply_identity();
    arrange_descriptors();
    report_stage(MS_STAGE_CONFINED);
    if ((spec.barriers & MS_BARRIER_BEFORE_EXEC) != 0) {
        await_barrier(MS_BARRIER_BEFORE_EXEC, 0);
    }
    load_filters_and_exec();
}

static _Noreturn void run_workload(int go_descriptor)
{
    wait_for_go(go_descriptor);
    if (spec.cgroup_fd != MS_NO_INDEX) {
        report_stage(MS_STAGE_CGROUP);
        int procs = openat(passed_fds[spec.cgroup_fd], "cgroup.procs", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        if (procs < 0) {
            fail("open cgroup.procs");
        }
        write_all(procs, "0", 1, "enter cgroup");
        (void)close(procs);
        if ((spec.namespaces & MS_NS_CGROUP) != 0 && unshare(CLONE_NEWCGROUP) != 0) {
            fail("unshare cgroup namespace");
        }
    } else if ((spec.namespaces & MS_NS_CGROUP) != 0 && unshare(CLONE_NEWCGROUP) != 0) {
        fail("unshare cgroup namespace");
    }
    prepare_root();
    configure_host_identity();
    set_stage(MS_STAGE_WORKING_DIRECTORY);
    if (chdir(spec.working_directory) != 0) {
        fail("change working directory");
    }
    finish_confinement();
    _exit(LAUNCHER_FAILURE_EXIT);
}

static int pidfd_open_checked(pid_t pid)
{
    long descriptor = syscall(SYS_pidfd_open, pid, 0U);
    if (descriptor < 0) {
        fail("open process handle");
    }
    return (int)descriptor;
}

/*
 * Publishes the workload (READY with a pidfd), releases it, and reports
 * EXECUTED when its close-on-exec status pipe closes without a failure byte.
 * In supervised lifetime the supervisor then stays alive as the workload's
 * parent: it kills the workload when the caller aborts or disappears, reaps
 * it, and reports EXITED with resource usage.
 */
static int supervise(pid_t child, int status_read, int go_write, bool supervised)
{
    set_stage(MS_STAGE_SUPERVISE);
    int process = pidfd_open_checked(child);
    struct ms_ready_payload ready = { .pid = (int32_t)child };
    if (!send_message(MS_MSG_READY, &ready, sizeof(ready), NULL, 0, &process, 1)) {
        (void)syscall(SYS_pidfd_send_signal, process, SIGKILL, NULL, 0U);
        fail("report workload");
    }
    const char token = 'g';
    write_all(go_write, &token, 1, "release workload");
    (void)close(go_write);
    char failure;
    ssize_t count;
    do {
        count = read(status_read, &failure, sizeof(failure));
    } while (count < 0 && errno == EINTR);
    (void)close(status_read);
    if (count != 0) {
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }
        _exit(LAUNCHER_FAILURE_EXIT);
    }
    (void)send_message(MS_MSG_EXECUTED, NULL, 0, NULL, 0, NULL, 0);
    if (!supervised) {
        (void)close(process);
        return 0;
    }
    bool killed = false;
    for (;;) {
        struct pollfd events[2] = {
            { .fd = process, .events = POLLIN },
            { .fd = killed ? -1 : control_fd, .events = POLLIN }
        };
        int ready_count = poll(events, 2U, -1);
        if (ready_count < 0 && errno == EINTR) {
            continue;
        }
        if (ready_count < 0) {
            fail("supervise workload");
        }
        if ((events[0].revents & POLLIN) != 0) {
            break;
        }
        if (events[1].revents != 0) {
            struct ms_header header;
            ssize_t received = recv(control_fd, &header, sizeof(header), MSG_DONTWAIT);
            if (received < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            /* ABORT, hangup, or anything unexpected ends the workload. */
            (void)syscall(SYS_pidfd_send_signal, process, SIGKILL, NULL, 0U);
            killed = true;
        }
    }
    int status = 0;
    struct rusage usage;
    memset(&usage, 0, sizeof(usage));
    while (wait4(child, &status, 0, &usage) < 0) {
        if (errno != EINTR) {
            fail("reap workload");
        }
    }
    (void)close(process);
    struct ms_exited_payload exited = {
        .wait_status = status,
        .user_microseconds = (uint64_t)usage.ru_utime.tv_sec * 1000000U + (uint64_t)usage.ru_utime.tv_usec,
        .system_microseconds = (uint64_t)usage.ru_stime.tv_sec * 1000000U + (uint64_t)usage.ru_stime.tv_usec,
        .max_rss_kibibytes = (uint64_t)usage.ru_maxrss
    };
    (void)send_message(MS_MSG_EXITED, &exited, sizeof(exited), NULL, 0, NULL, 0);
    return status;
}

static int exit_code_from_status(int status)
{
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return LAUNCHER_FAILURE_EXIT;
}

static void fail_operation(size_t index, const char *message)
{
    char detail[MS_MAX_DETAIL_BYTES];
    (void)snprintf(detail, sizeof(detail), "operation %lu: %s", (unsigned long)index, message);
    fail_with(MS_FAILURE_FILE_OPERATION, errno == 0 ? EINVAL : errno, detail);
}

static int open_beneath(int root, const char *path, int flags, bool allow_dot)
{
    if (strcmp(path, ".") == 0) {
        if (!allow_dot) {
            errno = EINVAL;
            return -1;
        }
        return fcntl(root, F_DUPFD_CLOEXEC, 3);
    }
    struct open_how how = {
        .flags = (uint64_t)(unsigned int)(flags | O_CLOEXEC),
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS
    };
    long descriptor;
    do {
        descriptor = syscall(SYS_openat2, root, path, &how, sizeof(how));
    } while (descriptor < 0 && errno == EAGAIN);
    return (int)descriptor;
}

static int open_operation_parent(int root, const char *path, char *name, size_t name_size)
{
    const char *slash = strrchr(path, '/');
    if (slash == NULL) {
        size_t length = strlen(path);
        if (length + 1U > name_size) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(name, path, length + 1U);
        return fcntl(root, F_DUPFD_CLOEXEC, 3);
    }
    size_t parent_length = (size_t)(slash - path);
    size_t name_length = strlen(slash + 1);
    if (parent_length >= MAX_STRING || name_length + 1U > name_size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    char parent_path[MAX_STRING + 1U];
    memcpy(parent_path, path, parent_length);
    parent_path[parent_length] = '\0';
    memcpy(name, slash + 1, name_length + 1U);
    return open_beneath(root, parent_path, O_PATH | O_DIRECTORY, false);
}

static void proc_fd_path(int descriptor, const char *name, char *buffer, size_t size)
{
    int count = name == NULL ? snprintf(buffer, size, "/proc/self/fd/%d", descriptor)
                             : snprintf(buffer, size, "/proc/self/fd/%d/%s", descriptor, name);
    if (count <= 0 || (size_t)count >= size) {
        errno = ENAMETOOLONG;
        fail("operation path too long");
    }
}

static void copy_file_data(int source, int destination, bool require_reflink)
{
    if (ioctl(destination, FICLONE, source) == 0) {
        return;
    }
    if (require_reflink) {
        fail("clone reflink");
    }
    char buffer[65536];
    for (;;) {
        ssize_t copied = (ssize_t)syscall(SYS_copy_file_range, source, NULL, destination, NULL, (size_t)sizeof(buffer), 0U);
        if (copied < 0 && errno == EINTR) {
            continue;
        }
        if (copied > 0) {
            continue;
        }
        if (copied == 0) {
            return;
        }
        if (errno != EXDEV && errno != EINVAL && errno != ENOSYS && errno != EOPNOTSUPP) {
            fail("copy file range");
        }
        break;
    }
    if (lseek(source, 0, SEEK_SET) < 0 || lseek(destination, 0, SEEK_SET) < 0) {
        fail("rewind file copy");
    }
    for (;;) {
        ssize_t read_count = read(source, buffer, sizeof(buffer));
        if (read_count < 0 && errno == EINTR) {
            continue;
        }
        if (read_count < 0) {
            fail("read clone source");
        }
        if (read_count == 0) {
            break;
        }
        size_t remaining = (size_t)read_count;
        const char *cursor = buffer;
        while (remaining > 0) {
            ssize_t written = write(destination, cursor, remaining);
            if (written < 0 && errno == EINTR) {
                continue;
            }
            if (written <= 0) {
                fail("write clone destination");
            }
            cursor += written;
            remaining -= (size_t)written;
        }
    }
}

static void copy_xattrs_path(const char *source, const char *destination)
{
    char names[65536];
    ssize_t name_length = llistxattr(source, names, sizeof(names));
    if (name_length < 0) {
        if (errno == ENOTSUP) {
            return;
        }
        fail("list clone xattrs");
    }
    for (char *name = names; name < names + name_length; name += strlen(name) + 1U) {
        char value[65536];
        ssize_t value_length = lgetxattr(source, name, value, sizeof(value));
        if (value_length < 0) {
            if (errno == ENOTSUP || errno == EPERM) {
                continue;
            }
            fail("read clone xattr");
        }
        if (lsetxattr(destination, name, value, (size_t)value_length, 0) != 0) {
            if ((errno == ENOTSUP || errno == EPERM) && strcmp(name, "security.selinux") == 0) {
                continue;
            }
            fail("write clone xattr");
        }
    }
}

struct hardlink_entry {
    dev_t device;
    ino_t inode;
    char path[PATH_MAX];
};

static struct hardlink_entry hardlinks[MAX_HARDLINKS];
static size_t hardlink_count;

static const char *remember_hardlink(dev_t device, ino_t inode, const char *path)
{
    for (size_t index = 0; index < hardlink_count; index++) {
        if (hardlinks[index].device == device && hardlinks[index].inode == inode) {
            return hardlinks[index].path;
        }
    }
    if (hardlink_count == MAX_HARDLINKS) {
        errno = EOVERFLOW;
        fail("hardlink map too large");
    }
    hardlinks[hardlink_count].device = device;
    hardlinks[hardlink_count].inode = inode;
    size_t length = strlen(path);
    if (length >= sizeof(hardlinks[hardlink_count].path)) {
        errno = ENAMETOOLONG;
        fail("hardlink path too long");
    }
    memcpy(hardlinks[hardlink_count].path, path, length + 1U);
    hardlink_count++;
    return NULL;
}

static void clone_node(int source_parent, const char *source_name, int destination_parent, const char *destination_name, bool require_reflink, unsigned int depth)
{
    if (depth > MAX_TREE_DEPTH) {
        errno = ELOOP;
        fail("clone tree depth exceeded");
    }
    struct stat status;
    if (fstatat(source_parent, source_name, &status, AT_SYMLINK_NOFOLLOW) != 0) {
        fail("inspect clone source");
    }
    char source_path[PATH_MAX];
    char destination_path[PATH_MAX];
    proc_fd_path(source_parent, source_name, source_path, sizeof(source_path));
    proc_fd_path(destination_parent, destination_name, destination_path, sizeof(destination_path));
    if (S_ISDIR(status.st_mode)) {
        if (mkdirat(destination_parent, destination_name, status.st_mode & 07777U) != 0) {
            fail("create clone directory");
        }
        int source_dir = openat(source_parent, source_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        int destination_dir = openat(destination_parent, destination_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (source_dir < 0 || destination_dir < 0) {
            fail("open clone directory");
        }
        DIR *stream = fdopendir(source_dir);
        if (stream == NULL) {
            fail("read clone directory");
        }
        source_dir = -1;
        for (;;) {
            errno = 0;
            struct dirent *entry = readdir(stream);
            if (entry == NULL) {
                if (errno != 0) {
                    fail("read clone directory entry");
                }
                break;
            }
            if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
                clone_node(dirfd(stream), entry->d_name, destination_dir, entry->d_name, require_reflink, depth + 1U);
            }
        }
        (void)closedir(stream);
        copy_xattrs_path(source_path, destination_path);
        if (fchownat(destination_parent, destination_name, status.st_uid, status.st_gid, AT_SYMLINK_NOFOLLOW) != 0 ||
            fchmodat(destination_parent, destination_name, status.st_mode & 07777U, 0) != 0) {
            fail("set clone directory metadata");
        }
        struct timespec times[2] = { status.st_atim, status.st_mtim };
        if (utimensat(destination_parent, destination_name, times, AT_SYMLINK_NOFOLLOW) != 0) {
            fail("set clone directory times");
        }
        (void)close(destination_dir);
        return;
    }
    if (S_ISREG(status.st_mode)) {
        if (status.st_nlink > 1U) {
            const char *existing = remember_hardlink(status.st_dev, status.st_ino, destination_path);
            if (existing != NULL) {
                if (linkat(AT_FDCWD, existing, destination_parent, destination_name, 0) != 0) {
                    fail("create clone hardlink");
                }
                return;
            }
        }
        int source = openat(source_parent, source_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        int destination = openat(destination_parent, destination_name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, status.st_mode & 07777U);
        if (source < 0 || destination < 0) {
            fail("open clone file");
        }
        copy_file_data(source, destination, require_reflink);
        (void)close(source);
        (void)close(destination);
    } else if (S_ISLNK(status.st_mode)) {
        char target[MAX_STRING + 1U];
        ssize_t length = readlinkat(source_parent, source_name, target, sizeof(target) - 1U);
        if (length < 0) {
            fail("read clone symlink");
        }
        target[length] = '\0';
        if (symlinkat(target, destination_parent, destination_name) != 0) {
            fail("create clone symlink");
        }
    } else if (S_ISFIFO(status.st_mode) || S_ISCHR(status.st_mode) || S_ISBLK(status.st_mode)) {
        if (mknodat(destination_parent, destination_name, status.st_mode, status.st_rdev) != 0) {
            fail("create clone node");
        }
    } else if (S_ISSOCK(status.st_mode)) {
        return;
    } else {
        errno = EINVAL;
        fail("unsupported clone node");
    }
    copy_xattrs_path(source_path, destination_path);
    if (fchownat(destination_parent, destination_name, status.st_uid, status.st_gid, AT_SYMLINK_NOFOLLOW) != 0) {
        fail("set clone owner");
    }
    if (!S_ISLNK(status.st_mode) && fchmodat(destination_parent, destination_name, status.st_mode & 07777U, 0) != 0) {
        fail("set clone mode");
    }
    struct timespec times[2] = { status.st_atim, status.st_mtim };
    if (utimensat(destination_parent, destination_name, times, AT_SYMLINK_NOFOLLOW) != 0) {
        fail("set clone times");
    }
}

static void remove_tree_at(int parent, const char *name, unsigned int depth)
{
    if (depth > MAX_TREE_DEPTH) {
        errno = ELOOP;
        fail("remove tree depth exceeded");
    }
    struct stat status;
    if (fstatat(parent, name, &status, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            return;
        }
        fail("inspect remove path");
    }
    if (S_ISDIR(status.st_mode)) {
        int directory = openat(parent, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (directory < 0) {
            fail("open remove directory");
        }
        DIR *stream = fdopendir(directory);
        if (stream == NULL) {
            fail("read remove directory");
        }
        directory = -1;
        for (;;) {
            errno = 0;
            struct dirent *entry = readdir(stream);
            if (entry == NULL) {
                if (errno != 0) {
                    fail("read remove directory entry");
                }
                break;
            }
            if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
                remove_tree_at(dirfd(stream), entry->d_name, depth + 1U);
            }
        }
        (void)closedir(stream);
        if (unlinkat(parent, name, AT_REMOVEDIR) != 0 && errno != ENOENT) {
            fail("remove directory");
        }
    } else if (unlinkat(parent, name, 0) != 0 && errno != ENOENT) {
        fail("remove path");
    }
}

static void perform_operation(size_t index)
{
    const struct file_operation *operation = &spec.operations[index];
    int directory = passed_fds[spec.operation_directories[operation->directory]];
    char name[NAME_MAX + 1U];
    int parent = open_operation_parent(directory, operation->path, name, sizeof(name));
    if (parent < 0) {
        fail_operation(index, "resolve operation parent");
    }
    switch (operation->kind) {
    case MS_OP_CHOWN:
        if (fchownat(parent, name, operation->first, operation->second, AT_SYMLINK_NOFOLLOW) != 0) {
            fail_operation(index, "change owner");
        }
        break;
    case MS_OP_CHMOD: {
        int target = openat(parent, name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (target < 0 || fchmod(target, operation->first) != 0) {
            fail_operation(index, "change mode");
        }
        (void)close(target);
        break;
    }
    case MS_OP_MKNOD: {
        mode_t type = operation->first == MS_NODE_FIFO ? S_IFIFO : operation->first == MS_NODE_CHAR ? S_IFCHR : S_IFBLK;
        if (mknodat(parent, name, type | (operation->second & 07777U), makedev(operation->third, operation->fourth)) != 0) {
            fail_operation(index, "make node");
        }
        break;
    }
    case MS_OP_SETXATTR: {
        int target = openat(parent, name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (target < 0 || fsetxattr(target, operation->second_path, operation->value, operation->value_length, 0) != 0) {
            fail_operation(index, "set extended attribute");
        }
        (void)close(target);
        break;
    }
    case MS_OP_CLONE_TREE: {
        int destination_directory = passed_fds[spec.operation_directories[operation->second_directory]];
        char destination_name[NAME_MAX + 1U];
        int destination_parent = open_operation_parent(destination_directory, operation->second_path, destination_name, sizeof(destination_name));
        if (destination_parent < 0) {
            fail_operation(index, "resolve clone destination");
        }
        hardlink_count = 0;
        clone_node(parent, name, destination_parent, destination_name, (operation->first & MS_CLONE_REQUIRE_REFLINK) != 0, 0);
        (void)close(destination_parent);
        break;
    }
    default:
        if (strcmp(operation->path, ".") == 0) {
            errno = EINVAL;
            fail_operation(index, "refuse to remove operation root");
        }
        remove_tree_at(parent, name, 0);
        break;
    }
    (void)close(parent);
}

static _Noreturn void run_file_operations_child(int namespace_write, int mapping_read)
{
    report_stage(MS_STAGE_NAMESPACES);
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) {
        fail("create file-operation namespaces");
    }
    const char token = 'n';
    write_all(namespace_write, &token, 1, "report namespaces");
    (void)close(namespace_write);
    char acknowledged;
    ssize_t count;
    do {
        count = read(mapping_read, &acknowledged, sizeof(acknowledged));
    } while (count < 0 && errno == EINTR);
    (void)close(mapping_read);
    if (count != (ssize_t)sizeof(acknowledged)) {
        errno = EPERM;
        fail("user namespace mapping was not installed");
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        fail("make operation mounts private");
    }
    if (setresgid(0, 0, 0) != 0 || setresuid(0, 0, 0) != 0) {
        fail("switch to operation root");
    }
    report_stage(MS_STAGE_FILE_OPERATIONS);
    for (size_t index = 0; index < spec.operation_count; index++) {
        perform_operation(index);
    }
    uint32_t completed = (uint32_t)spec.operation_count;
    (void)send_message(MS_MSG_OPERATIONS_DONE, &completed, sizeof(completed), NULL, 0, NULL, 0);
    _exit(0);
}

static _Noreturn void run_file_operations(void)
{
    check_namespace_support();
    int namespace_pipe[2];
    int mapping_pipe[2];
    make_pipe(namespace_pipe);
    make_pipe(mapping_pipe);
    pid_t worker = fork();
    if (worker < 0) {
        fail("fork file-operation worker");
    }
    if (worker == 0) {
        (void)close(namespace_pipe[0]);
        (void)close(mapping_pipe[1]);
        run_file_operations_child(namespace_pipe[1], mapping_pipe[0]);
    }
    (void)close(namespace_pipe[1]);
    (void)close(mapping_pipe[0]);
    char token;
    ssize_t count;
    do {
        count = read(namespace_pipe[0], &token, sizeof(token));
    } while (count < 0 && errno == EINTR);
    (void)close(namespace_pipe[0]);
    if (count == (ssize_t)sizeof(token)) {
        map_user_namespace(worker);
        token = 'm';
        write_all(mapping_pipe[1], &token, 1, "acknowledge id maps");
    }
    (void)close(mapping_pipe[1]);
    int status = 0;
    while (waitpid(worker, &status, 0) < 0) {
        if (errno != EINTR) {
            fail("wait for file-operation worker");
        }
    }
    _exit(exit_code_from_status(status));
}

static void make_pipe(int descriptors[2])
{
    if (pipe2(descriptors, O_CLOEXEC) != 0) {
        fail("create pipe");
    }
}

static int unshare_flags(void)
{
    int flags = CLONE_NEWUSER | CLONE_NEWNS;
    if ((spec.namespaces & MS_NS_PID) != 0) flags |= CLONE_NEWPID;
    if ((spec.namespaces & MS_NS_NET) != 0) flags |= CLONE_NEWNET;
    if ((spec.namespaces & MS_NS_IPC) != 0) flags |= CLONE_NEWIPC;
    if ((spec.namespaces & MS_NS_UTS) != 0) flags |= CLONE_NEWUTS;
    if ((spec.namespaces & MS_NS_TIME) != 0) flags |= CLONE_NEWTIME;
    return flags;
}

static _Noreturn void run_setup(int namespace_write, int mapping_read)
{
    if (spec.network_mode == MS_NETWORK_JOIN) {
        set_stage(MS_STAGE_NETWORK);
        if (setns(passed_fds[spec.network_fd], CLONE_NEWNET) != 0) {
            fail("join network namespace");
        }
    }
    if (running_as_root) {
        /*
         * The supplementary group list survives unshare, and setgroups is
         * denied inside the new namespace, so it is cleared here first.
         */
        set_stage(MS_STAGE_GROUPS);
        if (setgroups(0, NULL) != 0) {
            fail("clear supplementary groups");
        }
    }
    report_stage(MS_STAGE_NAMESPACES);
    if (spec.rootfs_fd != MS_NO_INDEX) {
        if (!running_as_root) {
            fail_with(MS_FAILURE_UNSUPPORTED, EPERM, "root filesystem descriptors require root privilege");
        }
        root_tree_fd = (int)syscall(SYS_open_tree, passed_fds[spec.rootfs_fd], "",
                                    OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH);
        if (root_tree_fd < 0) {
            fail("clone root filesystem descriptor");
        }
    }
    for (size_t index = 0; index < spec.mount_count; index++) {
        struct mount_entry *entry = &spec.mounts[index];
        if (entry->type != MS_MOUNT_DIRECTORY_FD && entry->type != MS_MOUNT_FILE_FD) {
            continue;
        }
        if (!running_as_root) {
            fail_with(MS_FAILURE_UNSUPPORTED, EPERM, "descriptor mounts require root privilege");
        }
        entry->tree_fd = (int)syscall(SYS_open_tree, passed_fds[entry->mode], "",
                                      OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH);
        if (entry->tree_fd < 0) {
            fail("clone descriptor mount");
        }
    }
    if (spec.has_rootfs_mount && has_directory_parameters(&spec.rootfs_mount)) {
        if (!running_as_root) {
            fail_with(MS_FAILURE_UNSUPPORTED, EPERM, "filesystem directory descriptors require root privilege");
        }
        spec.rootfs_mount.tree_fd = create_filesystem_mount(&spec.rootfs_mount);
    }
    for (size_t index = 0; index < spec.mount_count; index++) {
        struct mount_entry *entry = &spec.mounts[index];
        if (entry->type == MS_MOUNT_FILESYSTEM && has_directory_parameters(entry)) {
            if (!running_as_root) {
                fail_with(MS_FAILURE_UNSUPPORTED, EPERM, "filesystem directory descriptors require root privilege");
            }
            entry->tree_fd = create_filesystem_mount(entry);
        }
    }
    if (unshare(unshare_flags()) != 0) {
        fail("create namespaces");
    }
    const char token = 'n';
    write_all(namespace_write, &token, 1, "report namespaces");
    (void)close(namespace_write);
    char acknowledged;
    ssize_t count;
    do {
        count = read(mapping_read, &acknowledged, sizeof(acknowledged));
    } while (count < 0 && errno == EINTR);
    (void)close(mapping_read);
    if (count != (ssize_t)sizeof(acknowledged)) {
        errno = EPERM;
        fail("user namespace mapping was not installed");
    }
    if ((spec.identity_flags & MS_IDENTITY_TRUSTED_NAMESPACE_HOST) != 0 && setgroups(0, NULL) != 0) {
        fail("clear supplementary groups in mapped namespace");
    }
    if ((spec.barriers & MS_BARRIER_AFTER_NAMESPACES) != 0) {
        await_barrier(MS_BARRIER_AFTER_NAMESPACES, getpid());
    }
    int status_pipe[2];
    int go_pipe[2];
    make_pipe(status_pipe);
    make_pipe(go_pipe);
    pid_t workload = fork();
    if (workload < 0) {
        fail("fork workload");
    }
    if (workload == 0) {
        (void)close(status_pipe[0]);
        (void)close(go_pipe[1]);
        status_fd = status_pipe[1];
        run_workload(go_pipe[0]);
    }
    if (root_tree_fd >= 0) {
        (void)close(root_tree_fd);
        root_tree_fd = -1;
    }
    if (spec.has_rootfs_mount && spec.rootfs_mount.tree_fd >= 0) {
        (void)close(spec.rootfs_mount.tree_fd);
        spec.rootfs_mount.tree_fd = -1;
    }
    for (size_t index = 0; index < spec.mount_count; index++) {
        if (spec.mounts[index].tree_fd >= 0) {
            (void)close(spec.mounts[index].tree_fd);
            spec.mounts[index].tree_fd = -1;
        }
    }
    (void)close(status_pipe[1]);
    (void)close(go_pipe[0]);
    int status = supervise(workload, status_pipe[0], go_pipe[1], spec.lifetime == MS_LIFETIME_SUPERVISED);
    _exit(spec.lifetime == MS_LIFETIME_SUPERVISED ? exit_code_from_status(status) : 0);
}

static _Noreturn void run_create(void)
{
    check_namespace_support();
    int namespace_pipe[2];
    int mapping_pipe[2];
    make_pipe(namespace_pipe);
    make_pipe(mapping_pipe);
    pid_t setup = fork();
    if (setup < 0) {
        fail("fork setup process");
    }
    if (setup == 0) {
        (void)close(namespace_pipe[0]);
        (void)close(mapping_pipe[1]);
        run_setup(namespace_pipe[1], mapping_pipe[0]);
    }
    (void)close(namespace_pipe[1]);
    (void)close(mapping_pipe[0]);
    char token;
    ssize_t count;
    do {
        count = read(namespace_pipe[0], &token, sizeof(token));
    } while (count < 0 && errno == EINTR);
    (void)close(namespace_pipe[0]);
    if (count == (ssize_t)sizeof(token)) {
        map_user_namespace(setup);
        token = 'm';
        write_all(mapping_pipe[1], &token, 1, "acknowledge id maps");
    }
    (void)close(mapping_pipe[1]);
    int status = 0;
    while (waitpid(setup, &status, 0) < 0) {
        if (errno != EINTR) {
            fail("wait for setup process");
        }
    }
    _exit(exit_code_from_status(status));
}

static size_t read_cgroup_membership(const char *path, char *buffer, size_t size)
{
    size_t length = read_file(path, buffer, size);
    if (length == 0 || buffer[length - 1U] != '\n') {
        errno = EOVERFLOW;
        fail("invalid cgroup membership");
    }
    return length;
}

static pid_t pidfd_target(int descriptor)
{
    char path[64];
    char info[1024];
    (void)snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", descriptor);
    (void)read_file(path, info, sizeof(info));
    const char *line = strstr(info, "\nPid:");
    long pid = 0;
    if (line == NULL || sscanf(line + 5, "%ld", &pid) != 1 || pid <= 1) {
        reject_fd("join descriptor is not a live process handle");
    }
    return (pid_t)pid;
}

/*
 * Runs one command inside an existing sandbox. The target is named by a
 * pidfd but authorized by cgroup: after joining the sandbox cgroup, the
 * target must report identical membership and must still be alive through
 * its pidfd, so a recycled PID can never be joined.
 */
static _Noreturn void run_join(void)
{
    report_stage(MS_STAGE_JOIN);
    int process = passed_fds[spec.join_fd];
    pid_t target = pidfd_target(process);
    char path[64];
    (void)snprintf(path, sizeof(path), "/proc/%ld/root", (long)target);
    int root = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (root < 0) {
        fail("open sandbox root");
    }
    set_stage(MS_STAGE_CGROUP);
    int procs = openat(passed_fds[spec.cgroup_fd], "cgroup.procs", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (procs < 0) {
        fail("open cgroup.procs");
    }
    write_all(procs, "0", 1, "enter cgroup");
    (void)close(procs);
    static char own[4096];
    static char theirs[4096];
    (void)read_cgroup_membership("/proc/self/cgroup", own, sizeof(own));
    (void)snprintf(path, sizeof(path), "/proc/%ld/cgroup", (long)target);
    (void)read_cgroup_membership(path, theirs, sizeof(theirs));
    set_stage(MS_STAGE_JOIN);
    if (strcmp(own, theirs) != 0) {
        errno = ESRCH;
        fail("sandbox process is not in the expected cgroup");
    }
    if (syscall(SYS_pidfd_send_signal, process, 0, NULL, 0U) != 0) {
        fail("sandbox process is not running");
    }
    set_stage(MS_STAGE_GROUPS);
    if (setgroups(0, NULL) != 0) {
        fail("clear supplementary groups");
    }
    set_stage(MS_STAGE_JOIN);
    int flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID;
    if (spec.network_mode != MS_NETWORK_HOST) flags |= CLONE_NEWNET;
    if ((spec.namespaces & MS_NS_IPC) != 0) flags |= CLONE_NEWIPC;
    if ((spec.namespaces & MS_NS_UTS) != 0) flags |= CLONE_NEWUTS;
    if ((spec.namespaces & MS_NS_CGROUP) != 0) flags |= CLONE_NEWCGROUP;
    if ((spec.namespaces & MS_NS_TIME) != 0) flags |= CLONE_NEWTIME;
    if (setns(process, flags) != 0) {
        fail("join sandbox namespaces");
    }
    int status_pipe[2];
    int go_pipe[2];
    make_pipe(status_pipe);
    make_pipe(go_pipe);
    pid_t child = fork();
    if (child < 0) {
        fail("fork command");
    }
    if (child == 0) {
        (void)close(status_pipe[0]);
        (void)close(go_pipe[1]);
        status_fd = status_pipe[1];
        wait_for_go(go_pipe[0]);
        set_stage(MS_STAGE_ROOTFS);
        if (fchdir(root) != 0 || chroot(".") != 0) {
            fail("enter sandbox root");
        }
        (void)close(root);
        set_stage(MS_STAGE_WORKING_DIRECTORY);
        if (chdir(spec.working_directory) != 0) {
            fail("change working directory");
        }
        finish_confinement();
        _exit(LAUNCHER_FAILURE_EXIT);
    }
    (void)close(root);
    (void)close(status_pipe[1]);
    (void)close(go_pipe[0]);
    _exit(exit_code_from_status(supervise(child, status_pipe[0], go_pipe[1], true)));
}

static void close_inherited_descriptors(void)
{
    if (control_fd > 3 && syscall(SYS_close_range, 3U, (unsigned int)control_fd - 1U, 0U) != 0) {
        fail("close inherited descriptors");
    }
    if (syscall(SYS_close_range, (unsigned int)control_fd + 1U, UINT_MAX, 0U) != 0) {
        fail("close inherited descriptors");
    }
}

static void open_control_socket(const char *value)
{
    char *end = NULL;
    errno = 0;
    long descriptor = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || descriptor < 3 || descriptor > 1023) {
        errno = EINVAL;
        fail("invalid --control-fd");
    }
    int type = 0;
    socklen_t length = sizeof(type);
    if (getsockopt((int)descriptor, SOL_SOCKET, SO_TYPE, &type, &length) != 0 || type != SOCK_SEQPACKET) {
        errno = ENOTSOCK;
        fail("--control-fd is not a SOCK_SEQPACKET socket");
    }
    struct sockaddr_storage address;
    socklen_t address_length = sizeof(address);
    if (getsockname((int)descriptor, (struct sockaddr *)&address, &address_length) != 0 ||
        address.ss_family != AF_UNIX) {
        errno = ENOTSOCK;
        fail("--control-fd is not an AF_UNIX socket");
    }
    if (fcntl((int)descriptor, F_SETFD, FD_CLOEXEC) != 0) {
        fail("mark control socket close-on-exec");
    }
    control_fd = (int)descriptor;
}

/*
 * Callers such as the .NET runtime ignore SIGPIPE and may block signals.
 * Ignored dispositions and the mask survive exec, so the launcher restores
 * defaults before anything else; the workload starts with a clean signal state.
 */
static void reset_signals(void)
{
    sigset_t empty;
    if (sigemptyset(&empty) != 0 || sigprocmask(SIG_SETMASK, &empty, NULL) != 0) {
        fail("reset signal mask");
    }
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_DFL;
    for (int signal_number = 1; signal_number < NSIG; signal_number++) {
        if (signal_number != SIGKILL && signal_number != SIGSTOP) {
            /* Signals reserved by libc reject the call; they are never inherited as ignored. */
            (void)sigaction(signal_number, &action, NULL);
        }
    }
}

static _Noreturn void usage(void)
{
    errno = EINVAL;
    fail("usage: mauve-sandbox-launcher --control-fd N [--export pfc|bpf]");
}

int main(int argc, char **argv)
{
    const char *control = NULL;
    const char *export_format = NULL;
    reset_signals();
    for (int index = 1; index < argc; index++) {
        if (strcmp(argv[index], "--control-fd") == 0 && index + 1 < argc && control == NULL) {
            control = argv[++index];
        } else if (strcmp(argv[index], "--export") == 0 && index + 1 < argc && export_format == NULL &&
                   (strcmp(argv[index + 1], "pfc") == 0 || strcmp(argv[index + 1], "bpf") == 0)) {
            export_format = argv[++index];
        } else {
            usage();
        }
    }
    if (control == NULL) {
        usage();
    }
    open_control_socket(control);
    close_inherited_descriptors();

    static uint8_t payload[MS_MAX_SPEC_BYTES];
    uint16_t type = 0;
    size_t length = receive_message(&type, payload, sizeof(payload), passed_fds, MS_MAX_PASSED_FDS, &passed_fd_count);
    if (type != MS_MSG_SPEC) {
        reject_protocol("expected SPEC");
    }
    parse_spec(payload, length);
    validate_spec();
    if (spec.mode == MS_MODE_FILE_OPERATIONS && export_format != NULL) {
        reject_spec("file-operation mode cannot export seccomp");
    }
    if (spec.mode == MS_MODE_FILE_OPERATIONS) {
        report_stage(MS_STAGE_SPEC);
        check_privilege();
        prepare_descriptors();
        run_file_operations();
    }
    build_filters();
    if (export_format != NULL) {
        export_filters(export_format);
    }
    check_landlock_support();
    report_stage(MS_STAGE_SPEC);
    check_privilege();
    prepare_descriptors();
    if (is_join_mode()) {
        run_join();
    }
    run_create();
}
