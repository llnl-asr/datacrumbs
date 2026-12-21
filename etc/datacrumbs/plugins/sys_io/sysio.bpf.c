#include "sysio.bpf.h"

#include <datacrumbs/server/bpf/common.h>

struct file_t {
  u64 id;
  int fd;
};

DATACRUMBS_MAP(latest_fname, struct fn_key_t, u32);
DATACRUMBS_MAP(fd_fname, struct file_t, u32);
DATACRUMBS_MAP(latest_fd, struct fn_key_t, int);

// Entry arguments of a data call, carried to its exit: offset (when the call has one), user
// buffer, requested bytes, and the element size for fread/fwrite (which return items, not bytes).
struct sysio_args_t {
  u64 offset;
  u64 buf;
  u64 req;
  u64 elem;
  u32 has_offset;
};
DATACRUMBS_MAP(sysio_args, struct fn_key_t, struct sysio_args_t);

#define SYSIO_IOV_MAX 64
struct sysio_iovec_t {
  u64 base;
  u64 len;
};
// Sum of iov_len over the first SYSIO_IOV_MAX iovecs; *first is the first iovec's base.
static inline __attribute__((always_inline)) u64 sysio_iov_total(u64 iov, u64 cnt, u64* first) {
  u64 total = 0;
  *first = 0;
  for (int i = 0; i < SYSIO_IOV_MAX; i++) {
    if ((u64)i >= cnt) break;
    struct sysio_iovec_t v = {};
    if (bpf_probe_read_user(&v, sizeof(v), (const void*)(iov + i * sizeof(v))) != 0) break;
    if (i == 0) *first = v.base;
    total += v.len;
  }
  return total;
}

// Per-CPU buffer for the file name read in sysio_open_entry (too large for the stack).
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, struct string_t);
} sysio_fname_scratch SEC(".maps");

// Programs have bare sections (ksyscall/kretsyscall, and uprobe/uretprobe for fread/fwrite): the
// runtime attaches them to the functions a custom probe names, with an attach cookie that carries
// the event id (datacrumbs_cookie_event_id). The entry and exit program of one function get the
// same cookie.

#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
// Entry of a call on fd; args, when given, are kept for the exit (data calls).
static inline __attribute__((always_inline)) int sysio_entry(u64 event_id, int fd,
                                                             const struct sysio_args_t* args) {
  if (event_id == 0) return 0;  // attached without a known cookie
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) {
    return 0;  // not tracing this pid
  }
  bpf_map_update_elem(&latest_fd, &key, &fd, BPF_ANY);
  if (args != NULL) bpf_map_update_elem(&sysio_args, &key, args, BPF_ANY);
  // fn_value_t is too large for the 512-byte BPF stack; use the per-CPU scratch entry.
  struct fn_value_t* fn = get_scratch_fn_value();
  if (fn == NULL) return 0;
  __builtin_memset(fn, 0, sizeof(*fn));
  fn->ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&fn_pid_map, &key, fn, BPF_ANY);
  DBG_PRINTK("Pushed pid:%d, event_id:%llu to map\n", (u32)key.id, key.event_id);
  return 0;
}
#else
static inline __attribute__((always_inline)) int sysio_entry(u64 event_id, int fd,
                                                             const struct sysio_args_t* args) {
  return 0;
}
#endif

static inline __attribute__((always_inline)) int sysio_fd_init(u64 event_id, int fd) {
  return sysio_entry(event_id, fd, NULL);
}

static inline __attribute__((always_inline)) int sysio_data_init(u64 event_id, int fd, u64 offset,
                                                                 u64 buf, u64 req, u64 elem,
                                                                 u32 has_offset) {
  struct sysio_args_t args = {};
  args.offset = offset;
  args.buf = buf;
  args.req = req;
  args.elem = elem;
  args.has_offset = has_offset;
  return sysio_entry(event_id, fd, &args);
}

// Vector calls: the iovecs are read only for traced processes.
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
static inline __attribute__((always_inline)) int sysio_vec_init(u64 event_id, int fd, u64 offset,
                                                                u64 vec, u64 vlen, u32 has_offset) {
  if (event_id == 0) return 0;  // attached without a known cookie
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;
  u64 buf;
  u64 req = sysio_iov_total(vec, vlen, &buf);
  return sysio_data_init(event_id, fd, offset, buf, req, 1, has_offset);
}
#else
static inline __attribute__((always_inline)) int sysio_vec_init(u64 event_id, int fd, u64 offset,
                                                                u64 vec, u64 vlen, u32 has_offset) {
  return 0;
}
#endif

#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
static inline __attribute__((always_inline)) int sysio_data_exit(struct pt_regs* ctx,
                                                                 u64 event_id) {
  if (event_id == 0) return 0;  // attached without a known cookie
  u64 te = bpf_ktime_get_ns();
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) {
    return 0;  // not tracing this pid
  }
  struct fn_value_t* fn = bpf_map_lookup_elem(&fn_pid_map, &key);
  if (fn == 0) return 0;  // missed entry
  DATACRUMBS_SKIP_SMALL_EVENTS(fn, te);
  struct sysio_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct sysio_event_t, event);
  event->type = DATACRUMBS_PLUGIN_TYPE_SYS_IO;
  event->id = key.id;
  event->event_id = key.event_id;
  DATACRUMBS_COLLECT_TIME(event);
  event->size = 0;
  event->fhash = 0;  // Initialize fhash to empty
  event->size += PT_REGS_RC(ctx);
  event->offset = 0;
  event->buf = 0;
  event->req = 0;
  event->has_offset = 0;
  struct sysio_args_t* args = bpf_map_lookup_elem(&sysio_args, &key);
  if (args != 0) {
    event->offset = args->offset;
    event->buf = args->buf;
    event->req = args->req;
    event->has_offset = args->has_offset;
    // fread/fwrite return items: report bytes.
    if (args->elem > 1 && (long long)event->size > 0) event->size *= args->elem;
    bpf_map_delete_elem(&sysio_args, &key);
  }
  int* fd_ptr = bpf_map_lookup_elem(&latest_fd, &key);
  if (fd_ptr != 0) {
    DBG_PRINTK("Found fd:%d, event_id:%llu\n", *fd_ptr, key.event_id);
    struct file_t file_key = {};
    file_key.id = key.id >> 32;  // by process (TGID): threads share fds
    file_key.fd = *fd_ptr;
    u32* fhash = bpf_map_lookup_elem(&fd_fname, &file_key);
    if (fhash != 0) {
      event->fhash = *fhash;
      DBG_PRINTK("Found fd:%d, file:%u, event_id:%llu\n", *fd_ptr, *fhash, key.event_id);
    } else {
      DBG_PRINTK("Not Found fd:%d, file:%u, event_id:%llu\n", *fd_ptr, *fhash, key.event_id);
    }
  } else {
    DBG_PRINTK("Not Found fd:%d, event_id:%llu\n", *fd_ptr, key.event_id);
  }
  DATACRUMBS_EVENT_SUBMIT(event, key.id, event_id);
  return 0;
}
#else
static inline __attribute__((always_inline)) int sysio_data_exit(struct pt_regs* ctx,
                                                                 u64 event_id) {
  return 0;
}
#endif

#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
static inline __attribute__((always_inline)) int sysio_metadata_exit(struct pt_regs* ctx,
                                                                     u64 event_id) {
  if (event_id == 0) return 0;  // attached without a known cookie
  u64 te = bpf_ktime_get_ns();
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) {
    return 0;  // not tracing this pid
  }
  struct fn_value_t* fn = bpf_map_lookup_elem(&fn_pid_map, &key);
  if (fn == 0) return 0;  // missed entry
  DATACRUMBS_SKIP_SMALL_EVENTS(fn, te);
  struct sysio_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct sysio_event_t, event);
  event->type = DATACRUMBS_PLUGIN_TYPE_SYS_IO;
  event->id = key.id;
  event->event_id = key.event_id;
  DATACRUMBS_COLLECT_TIME(event);
  event->size = 0;
  event->fhash = 0;  // Initialize fhash to empty
  event->offset = 0;
  event->buf = 0;
  event->req = 0;
  event->has_offset = 0;
  int* fd_ptr = bpf_map_lookup_elem(&latest_fd, &key);
  if (fd_ptr != 0) {
    DBG_PRINTK("Found fd:%d, event_id:%llu\n", *fd_ptr, key.event_id);
    struct file_t file_key = {};
    file_key.id = key.id >> 32;  // by process (TGID): threads share fds
    file_key.fd = *fd_ptr;
    u32* fhash = bpf_map_lookup_elem(&fd_fname, &file_key);
    if (fhash != 0) {
      event->fhash = *fhash;
      DBG_PRINTK("Found fd:%d, file:%u, event_id:%llu\n", *fd_ptr, *fhash, key.event_id);
    } else {
      DBG_PRINTK("Not Found fd:%d, file:%u, event_id:%llu\n", *fd_ptr, *fhash, key.event_id);
    }
  } else {
    DBG_PRINTK("Not Found fd:%d, event_id:%llu\n", *fd_ptr, key.event_id);
  }
  DATACRUMBS_EVENT_SUBMIT(event, key.id, event_id);
  return 0;
}
#else
static inline __attribute__((always_inline)) int sysio_metadata_exit(struct pt_regs* ctx,
                                                                     u64 event_id) {
  return 0;
}
#endif

#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
static inline __attribute__((always_inline)) int sysio_open_entry(struct pt_regs* ctx, u64 event_id,
                                                                  const char* filename) {
  if (event_id == 0) return 0;  // attached without a known cookie
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) {
    return 0;  // not tracing this pid
  }
  DBG_PRINTK("Pushed pid:%d, event_id:%llu to map\n", (u32)key.id, key.event_id);
  u32 zero = 0;
  struct string_t* fname_i = bpf_map_lookup_elem(&sysio_fname_scratch, &zero);
  if (fname_i == NULL) return 0;
  int len = bpf_probe_read_user_str(fname_i->str, MAX_STR_READ_LEN, filename);
  fname_i->len = len * 8;

#if defined(DATACRUMBS_ENABLE_INCLUSION_PATH) && (DATACRUMBS_ENABLE_INCLUSION_PATH == 1)
  int found = prefix_search(&inclusion_path_trie, fname_i);
  if (!found) {
    DBG_PRINTK("Skipping openat for %s as it is not in inclusion path trie\n", fname_i->str);
    return 0;  // Skip if not in inclusion path
  }
#endif
  u32 fhash = hash_and_store(fname_i, len);
  bpf_map_update_elem(&latest_fname, &key, &fhash, BPF_ANY);
  // fn_value_t is too large for the 512-byte BPF stack; use the per-CPU scratch entry.
  struct fn_value_t* fn = get_scratch_fn_value();
  if (fn == NULL) return 0;
  __builtin_memset(fn, 0, sizeof(*fn));
  fn->ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&fn_pid_map, &key, fn, BPF_ANY);
  DBG_PRINTK("Pushed filename:%s with len: %dfor pid:%d, event_id:%llu to map\n", fname_i->str, len,
             (u32)key.id, key.event_id);
  return 0;
}
#else
static inline __attribute__((always_inline)) int sysio_open_entry(struct pt_regs* ctx, u64 event_id,
                                                                  const char* filename) {
  return 0;
}
#endif

#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
static inline __attribute__((always_inline)) int sysio_open_exit(struct pt_regs* ctx,
                                                                 u64 event_id) {
  if (event_id == 0) return 0;  // attached without a known cookie
  u64 te = bpf_ktime_get_ns();
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) {
    return 0;  // not tracing this pid
  }
  struct fn_value_t* fn = bpf_map_lookup_elem(&fn_pid_map, &key);
  if (fn == 0) return 0;  // missed entry
  DATACRUMBS_SKIP_SMALL_EVENTS(fn, te);
  struct sysio_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct sysio_event_t, event);

  event->type = DATACRUMBS_PLUGIN_TYPE_SYS_IO;
  event->id = key.id;
  event->event_id = key.event_id;
  DATACRUMBS_COLLECT_TIME(event);
  event->size = 0;
  event->fhash = 0;  // Initialize fhash to empty
  event->offset = 0;
  event->buf = 0;
  event->req = 0;
  event->has_offset = 0;
  u32* fhash = bpf_map_lookup_elem(&latest_fname, &key);
  if (fhash != 0) {
    event->fhash = *fhash;
    struct file_t file_key = {};
    int fd = PT_REGS_RC(ctx);
    if (fd > 0) {
      file_key.id = key.id >> 32;  // by process (TGID): threads share fds
      file_key.fd = fd;
      DBG_PRINTK("Adding Found fd:%d, file:%u event_id:%llu\n", fd, *fhash, key.event_id);
      bpf_map_update_elem(&fd_fname, &file_key, fhash, BPF_ANY);
    }
  }
  DATACRUMBS_EVENT_SUBMIT(event, key.id, event_id);
  return 0;
}
#else
static inline __attribute__((always_inline)) int sysio_open_exit(struct pt_regs* ctx,
                                                                 u64 event_id) {
  return 0;
}
#endif

SEC("ksyscall")
int BPF_KSYSCALL(openat_entry, int dfd, const char* filename, int flags) {
  return sysio_open_entry(ctx, datacrumbs_cookie_event_id(ctx), filename);
}

SEC("kretsyscall")
int BPF_KRETPROBE(openat_exit) {
  return sysio_open_exit(ctx, datacrumbs_cookie_event_id(ctx));
}

SEC("ksyscall")
int BPF_KSYSCALL(read_entry, int fd, void* data, u64 count) {
  return sysio_data_init(datacrumbs_cookie_event_id(ctx), fd, 0, (u64)data, count, 1, 0);
}
SEC("kretsyscall")
int BPF_KRETPROBE(read_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(write_entry, int fd, const void* data, u64 count) {
  return sysio_data_init(datacrumbs_cookie_event_id(ctx), fd, 0, (u64)data, count, 1, 0);
}
SEC("kretsyscall")
int BPF_KRETPROBE(write_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(close_entry, int fd) {
  return sysio_fd_init(datacrumbs_cookie_event_id(ctx), fd);
}
SEC("kretsyscall")
int BPF_KRETPROBE(close_exit) {
  return sysio_metadata_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(fallocate_entry, int fd, int mode, int offset, int len) {
  return sysio_fd_init(datacrumbs_cookie_event_id(ctx), fd);
}
SEC("kretsyscall")
int BPF_KRETPROBE(fallocate_exit) {
  return sysio_metadata_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(fdatasync_entry, int fd) {
  return sysio_fd_init(datacrumbs_cookie_event_id(ctx), fd);
}
SEC("kretsyscall")
int BPF_KRETPROBE(fdatasync_exit) {
  return sysio_metadata_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(flock_entry, int fd, int cmd) {
  return sysio_fd_init(datacrumbs_cookie_event_id(ctx), fd);
}
SEC("kretsyscall")
int BPF_KRETPROBE(flock_exit) {
  return sysio_metadata_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(fsync_entry, int fd) {
  return sysio_fd_init(datacrumbs_cookie_event_id(ctx), fd);
}
SEC("kretsyscall")
int BPF_KRETPROBE(fsync_exit) {
  return sysio_metadata_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(ftruncate_entry, int fd, int length) {
  return sysio_fd_init(datacrumbs_cookie_event_id(ctx), fd);
}
SEC("kretsyscall")
int BPF_KRETPROBE(ftruncate_exit) {
  return sysio_metadata_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(lseek_entry, int fd, int offset, int whence) {
  return sysio_fd_init(datacrumbs_cookie_event_id(ctx), fd);
}
SEC("kretsyscall")
int BPF_KRETPROBE(lseek_exit) {
  return sysio_metadata_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(pread64_entry, int fd, void* buf, u64 count, u64 pos) {
  return sysio_data_init(datacrumbs_cookie_event_id(ctx), fd, pos, (u64)buf, count, 1, 1);
}
SEC("kretsyscall")
int BPF_KRETPROBE(pread64_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}

SEC("ksyscall")
int BPF_KSYSCALL(preadv_entry, int fd, u64 vec, u64 vlen, u64 pos_l, u64 pos_h) {
  return sysio_vec_init(datacrumbs_cookie_event_id(ctx), fd, pos_l, vec, vlen, 1);
}
SEC("kretsyscall")
int BPF_KRETPROBE(preadv_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(preadv2_entry, int fd, u64 vec, u64 vlen, u64 pos_l, u64 pos_h, u64 flags) {
  // offset -1: the file position
  return sysio_vec_init(datacrumbs_cookie_event_id(ctx), fd, pos_l, vec, vlen, pos_l != (u64)-1);
}
SEC("kretsyscall")
int BPF_KRETPROBE(preadv2_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(pwrite64_entry, int fd, const void* data, u64 count, u64 pos) {
  return sysio_data_init(datacrumbs_cookie_event_id(ctx), fd, pos, (u64)data, count, 1, 1);
}
SEC("kretsyscall")
int BPF_KRETPROBE(pwrite64_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(pwritev_entry, int fd, u64 vec, u64 vlen, u64 pos_l, u64 pos_h) {
  return sysio_vec_init(datacrumbs_cookie_event_id(ctx), fd, pos_l, vec, vlen, 1);
}
SEC("kretsyscall")
int BPF_KRETPROBE(pwritev_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(pwritev2_entry, int fd, u64 vec, u64 vlen, u64 pos_l, u64 pos_h, u64 flags) {
  // offset -1: the file position
  return sysio_vec_init(datacrumbs_cookie_event_id(ctx), fd, pos_l, vec, vlen, pos_l != (u64)-1);
}
SEC("kretsyscall")
int BPF_KRETPROBE(pwritev2_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(readahead_entry, int fd, u64 offset, u64 count) {
  return sysio_fd_init(datacrumbs_cookie_event_id(ctx), fd);
}
SEC("kretsyscall")
int BPF_KRETPROBE(readahead_exit) {
  return sysio_metadata_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(readv_entry, int fd, u64 vec, u64 vlen) {
  return sysio_vec_init(datacrumbs_cookie_event_id(ctx), fd, 0, vec, vlen, 0);
}
SEC("kretsyscall")
int BPF_KRETPROBE(readv_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("ksyscall")
int BPF_KSYSCALL(writev_entry, int fd, u64 vec, u64 vlen) {
  return sysio_vec_init(datacrumbs_cookie_event_id(ctx), fd, 0, vec, vlen, 0);
}
SEC("kretsyscall")
int BPF_KRETPROBE(writev_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}

SEC("ksyscall")
int BPF_KSYSCALL(open_entry, const char* filename, int flags, int mode) {
  sysio_open_entry(ctx, datacrumbs_cookie_event_id(ctx), filename);
  return 0;
}
SEC("kretsyscall")
int BPF_KRETPROBE(open_exit, struct pt_regs* regs) {
  sysio_open_exit(ctx, datacrumbs_cookie_event_id(ctx));
  return 0;
}

SEC("ksyscall")
int BPF_KSYSCALL(openat2_entry, int dfd, const char* filename, int flags) {
  sysio_open_entry(ctx, datacrumbs_cookie_event_id(ctx), filename);
  return 0;
}
SEC("kretsyscall")
int BPF_KRETPROBE(openat2_exit) {
  sysio_open_exit(ctx, datacrumbs_cookie_event_id(ctx));
  return 0;
}

// stdio: fread/fwrite are libc calls (uprobes; capture.yaml gives the binary), with the fd from
// FILE->_fileno and the bytes as items returned x element size. No file offset at this layer (the
// FILE buffer hides it); the read()/write() calls they issue are traced on their own.
#define SYSIO_FILE_FILENO 112  // offsetof(FILE, _fileno) in glibc on LP64 targets
static inline __attribute__((always_inline)) int sysio_file_fd(const void* stream) {
  int fd = -1;
  if (stream) bpf_probe_read_user(&fd, sizeof(fd), (const char*)stream + SYSIO_FILE_FILENO);
  return fd;
}
SEC("uprobe")
int BPF_UPROBE(fread_entry, void* ptr, u64 size, u64 nmemb, void* stream) {
  return sysio_data_init(datacrumbs_cookie_event_id(ctx), sysio_file_fd(stream), 0, (u64)ptr,
                         size * nmemb, size, 0);
}
SEC("uretprobe")
int BPF_URETPROBE(fread_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
SEC("uprobe")
int BPF_UPROBE(fwrite_entry, const void* ptr, u64 size, u64 nmemb, void* stream) {
  return sysio_data_init(datacrumbs_cookie_event_id(ctx), sysio_file_fd(stream), 0, (u64)ptr,
                         size * nmemb, size, 0);
}
SEC("uretprobe")
int BPF_URETPROBE(fwrite_exit) {
  return sysio_data_exit(ctx, datacrumbs_cookie_event_id(ctx));
}
