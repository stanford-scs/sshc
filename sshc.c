#include "config.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define SSH_AGENT_FAILURE 5
#define SSH2_AGENT_FAILURE 30
#define SSH2_AGENTC_SIGN_REQUEST 13
#define MAX_AGENT_PACKET (1024U * 1024U)

static volatile sig_atomic_t g_terminate = 0;
static int g_listen_fd = -1;
static char g_socket_path[PATH_MAX];
static char g_socket_dir[PATH_MAX];

static void
cleanup_socket(void)
{
  if (g_socket_path[0] != '\0')
    unlink(g_socket_path);
  if (g_socket_dir[0] != '\0')
    rmdir(g_socket_dir);
}

static void
on_signal(int sig)
{
  (void)sig;
  g_terminate = 1;
  if (g_listen_fd >= 0)
    close(g_listen_fd);
  g_listen_fd = -1;
}

static int
install_signal_handlers(void)
{
  struct sigaction sa;

  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);

  if (sigaction(SIGINT, &sa, NULL) < 0 || sigaction(SIGTERM, &sa, NULL) < 0 ||
      sigaction(SIGHUP, &sa, NULL) < 0 || sigaction(SIGQUIT, &sa, NULL) < 0)
    return -1;
  return 0;
}

static int
write_all(int fd, const void *buf, size_t len)
{
  const unsigned char *p = (const unsigned char *)buf;
  size_t done = 0;
  while (done < len) {
    ssize_t n = write(fd, p + done, len - done);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (n == 0)
      return -1;
    done += (size_t)n;
  }
  return 0;
}

static int
read_all(int fd, void *buf, size_t len)
{
  unsigned char *p = (unsigned char *)buf;
  size_t done = 0;
  while (done < len) {
    ssize_t n = read(fd, p + done, len - done);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (n == 0)
      return -1;
    done += (size_t)n;
  }
  return 0;
}

static int
read_packet(int fd, unsigned char **payload, uint32_t *len_out)
{
  uint32_t net_len = 0;
  ssize_t n = read(fd, &net_len, sizeof(net_len));
  if (n == 0)
    return 0;
  if (n < 0) {
    if (errno == EINTR)
      return read_packet(fd, payload, len_out);
    return -1;
  }

  if ((size_t)n < sizeof(net_len))
    if (read_all(fd, ((unsigned char *)&net_len) + (size_t)n,
                 sizeof(net_len) - (size_t)n) < 0)
      return -1;

  uint32_t len = ntohl(net_len);
  if (len > MAX_AGENT_PACKET)
    return -1;

  unsigned char *buf = NULL;
  if (len > 0) {
    buf = (unsigned char *)malloc(len);
    if (!buf)
      return -1;
    if (read_all(fd, buf, len) < 0) {
      free(buf);
      return -1;
    }
  }

  *payload = buf;
  *len_out = len;
  return 1;
}

static int
send_packet(int fd, const unsigned char *payload, uint32_t len)
{
  uint32_t net_len = htonl(len);
  if (write_all(fd, &net_len, sizeof(net_len)) < 0)
    return -1;
  if (len > 0 && write_all(fd, payload, len) < 0)
    return -1;
  return 0;
}

static int
send_failure_code(int fd, unsigned char failure_code)
{
  return send_packet(fd, &failure_code, 1);
}

static int
connect_unix_socket(const char *path)
{
  struct sockaddr_un addr;
  int fd = -1;

  if (!path)
    return -1;

  if (strlen(path) >= sizeof(addr.sun_path))
    return -1;

  fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;

  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static bool
askpass_confirm(const char *askpass, const char *agent_name)
{
  pid_t pid;
  int status = 0;
  char prompt[512];
  const char *name =
      (agent_name && agent_name[0] != '\0') ? agent_name : "remote host";

  if (snprintf(prompt, sizeof(prompt),
               "sshc: allow SSH signature request for %s?",
               name) >= (int)sizeof(prompt))
    return false;

  pid = fork();
  if (pid < 0)
    return false;
  if (pid == 0) {
    setenv("SSH_ASKPASS_REQUIRE", "force", 1);
    execl(askpass, askpass, prompt, (char *)NULL);
    _exit(127);
  }

  while (waitpid(pid, &status, 0) < 0) {
    if (errno == EINTR)
      continue;
    return false;
  }

  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int
forward_request_and_reply(int client_fd, int upstream_fd,
                          const unsigned char *req, uint32_t req_len)
{
  unsigned char *resp = NULL;
  uint32_t resp_len = 0;
  int rr;

  if (send_packet(upstream_fd, req, req_len) < 0)
    return -1;

  rr = read_packet(upstream_fd, &resp, &resp_len);
  if (rr <= 0) {
    free(resp);
    return -1;
  }

  if (send_packet(client_fd, resp, resp_len) < 0) {
    free(resp);
    return -1;
  }

  free(resp);
  return 0;
}

static int
handle_client(int client_fd, const char *upstream_sock, const char *askpass,
              const char *agent_name)
{
  int upstream_fd = connect_unix_socket(upstream_sock);
  if (upstream_fd < 0) {
    send_failure_code(client_fd, SSH_AGENT_FAILURE);
    return -1;
  }

  while (!g_terminate) {
    unsigned char *req = NULL;
    uint32_t req_len = 0;
    int rr = read_packet(client_fd, &req, &req_len);
    if (rr == 0) {
      free(req);
      break;
    }
    if (rr < 0) {
      free(req);
      break;
    }

    if (req_len > 0 && req[0] == SSH2_AGENTC_SIGN_REQUEST) {
      bool allow = askpass_confirm(askpass, agent_name);
      if (!allow) {
        if (send_failure_code(client_fd, SSH2_AGENT_FAILURE) < 0) {
          free(req);
          break;
        }
        free(req);
        continue;
      }
    }

    if (forward_request_and_reply(client_fd, upstream_fd, req, req_len) < 0) {
      free(req);
      break;
    }
    free(req);
  }

  close(upstream_fd);
  return 0;
}

static int
ensure_directory_path(const char *dir)
{
  char tmp[PATH_MAX];
  size_t len;
  char *p;

  if (!dir || dir[0] == '\0')
    return 0;

  len = strlen(dir);
  if (len >= sizeof(tmp))
    return -1;

  memcpy(tmp, dir, len + 1);
  if (len > 1 && tmp[len - 1] == '/')
    tmp[len - 1] = '\0';

  for (p = tmp + 1; *p; p++) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(tmp, 0700) < 0 && errno != EEXIST) {
        return -1;
      }
      *p = '/';
    }
  }

  if (mkdir(tmp, 0700) < 0 && errno != EEXIST)
    return -1;

  return 0;
}

static int
ensure_parent_directory(const char *path)
{
  char dir[PATH_MAX];
  const char *slash;
  size_t len;

  if (!path)
    return -1;

  slash = strrchr(path, '/');
  if (!slash || slash == path)
    return 0;

  len = (size_t)(slash - path);
  if (len >= sizeof(dir))
    return -1;

  memcpy(dir, path, len);
  dir[len] = '\0';
  return ensure_directory_path(dir);
}

static int
create_listen_socket(const char *path)
{
  int fd;
  struct sockaddr_un addr;

  if (strlen(path) >= sizeof(addr.sun_path))
    return -1;

  if (ensure_parent_directory(path) < 0)
    return -1;

  fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;

  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

  unlink(path);
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    close(fd);
    return -1;
  }
  if (chmod(path, 0600) < 0) {
    close(fd);
    unlink(path);
    return -1;
  }
  if (listen(fd, 16) < 0) {
    close(fd);
    unlink(path);
    return -1;
  }

  return fd;
}

enum shell_format { SHELL_AUTO = 0, SHELL_SH, SHELL_CSH };

static enum shell_format
resolve_shell_format(enum shell_format requested)
{
  const char *shell;
  const char *base;

  if (requested != SHELL_AUTO)
    return requested;

  shell = getenv("SHELL");
  if (!shell || shell[0] == '\0')
    return SHELL_SH;

  base = strrchr(shell, '/');
  base = base ? base + 1 : shell;
  if (strstr(base, "csh") != NULL)
    return SHELL_CSH;
  return SHELL_SH;
}

static void
print_env_lines(const char *sock, pid_t pid, enum shell_format fmt)
{
  fmt = resolve_shell_format(fmt);
  if (fmt == SHELL_CSH) {
    printf("setenv SSH_AUTH_SOCK %s;\n", sock);
    printf("setenv SSH_AGENT_PID %ld;\n", (long)pid);
    printf("echo Agent pid %ld;\n", (long)pid);
  }
  else {
    printf("SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\n", sock);
    printf("SSH_AGENT_PID=%ld; export SSH_AGENT_PID;\n", (long)pid);
    printf("echo Agent pid %ld;\n", (long)pid);
  }
  fflush(stdout);
}

static int
run_server_loop(int listen_fd, const char *upstream_sock, const char *askpass,
                const char *agent_name, pid_t child_pid, int *child_status)
{
  while (!g_terminate) {
    struct pollfd pfd;
    int pr;

    if (child_pid > 0) {
      int st = 0;
      pid_t wr = waitpid(child_pid, &st, WNOHANG);
      if (wr == child_pid) {
        if (child_status)
          *child_status = st;
        return 0;
      }
      if (wr < 0 && errno == ECHILD)
        return 0;
    }

    pfd.fd = listen_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    pr = poll(&pfd, 1, 250);
    if (pr < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (pr == 0)
      continue;
    if (pfd.revents & POLLIN) {
      int client_fd = accept(listen_fd, NULL, NULL);
      if (client_fd < 0) {
        if (errno == EINTR)
          continue;
        if (errno == EBADF || errno == EINVAL)
          return 0;
        continue;
      }
      handle_client(client_fd, upstream_sock, askpass, agent_name);
      close(client_fd);
    }
  }
  return 0;
}

static int
make_auto_socket_path(char *out_path, size_t out_len, char *out_dir,
                      size_t out_dir_len)
{
  char tmp_template[] = "/tmp/sshc-XXXXXX";
  char *dir = mkdtemp(tmp_template);
  if (!dir)
    return -1;

  if (strlen(dir) + strlen("/agent.sock") + 1 > out_len) {
    rmdir(dir);
    return -1;
  }
  if (strlen(dir) + 1 > out_dir_len) {
    rmdir(dir);
    return -1;
  }

  strncpy(out_dir, dir, out_dir_len - 1);
  out_dir[out_dir_len - 1] = '\0';
  if (snprintf(out_path, out_len, "%s/agent.sock", dir) >= (int)out_len) {
    rmdir(dir);
    return -1;
  }
  return 0;
}

static bool
option_takes_value(const char *arg)
{
  static const char *opts = "bcDEeFIiJLlmOopQRSWw";

  if (!arg || arg[0] != '-' || arg[1] == '\0' || arg[1] == '-')
    return false;
  if (strlen(arg) != 2)
    return false;
  return strchr(opts, arg[1]) != NULL;
}

static const char *
normalize_name(const char *dest)
{
  const char *at = strrchr(dest, '@');
  if (at && at[1] != '\0')
    return at + 1;
  return dest;
}

static const char *
infer_name_from_ssh_args(int argc, char **argv)
{
  int i;
  for (i = 0; i < argc; i++) {
    const char *arg = argv[i];
    if (!arg)
      continue;
    if (strcmp(arg, "--") == 0) {
      if (i + 1 < argc)
        return normalize_name(argv[i + 1]);
      return NULL;
    }
    if (arg[0] == '-' && arg[1] != '\0') {
      if (option_takes_value(arg) && i + 1 < argc)
        i++;
      continue;
    }
    return normalize_name(arg);
  }
  return NULL;
}

static int
daemonize_self(void)
{
  int devnull;
  if (setsid() < 0)
    return -1;

  devnull = open("/dev/null", O_RDWR);
  if (devnull < 0)
    return -1;
  dup2(devnull, STDIN_FILENO);
  dup2(devnull, STDOUT_FILENO);
  dup2(devnull, STDERR_FILENO);
  if (devnull > STDERR_FILENO)
    close(devnull);
  return 0;
}

static int
spawn_child(char *const argv[], const char *child_auth_sock, pid_t *pid_out)
{
  pid_t pid = fork();
  if (pid < 0)
    return -1;
  if (pid == 0) {
    setenv("SSH_AUTH_SOCK", child_auth_sock, 1);
    execvp(argv[0], argv);
    _exit(127);
  }
  *pid_out = pid;
  return 0;
}

static int
status_to_exit_code(int st)
{
  if (WIFEXITED(st))
    return WEXITSTATUS(st);
  if (WIFSIGNALED(st))
    return 128 + WTERMSIG(st);
  return 1;
}

static void
usage(FILE *out)
{
  fprintf(out,
          "Usage: sshc [-D] [-s|-c] [-a path] [-n name] [-- cmd ...]\n"
          "       sshc [-D] [-a path] [-n name] [ssh-destination-and-args]\n");
}

enum run_mode { MODE_ENV = 0, MODE_CMD, MODE_WRAP_SSH };

struct sshc_options {
  const char *listen_arg;
  const char *name_override;
  enum shell_format fmt;
  bool debug_foreground;
  enum run_mode mode;
  int cmd_index;
  int ssh_index;
};

static int
parse_options(int argc, char **argv, struct sshc_options *opts)
{
  int opt;

  memset(opts, 0, sizeof(*opts));
  opts->fmt = SHELL_AUTO;
  opts->mode = MODE_ENV;

  while ((opt = getopt(argc, argv, "+a:Dscn:h")) != -1) {
    switch (opt) {
    case 'a':
      opts->listen_arg = optarg;
      break;
    case 'D':
      opts->debug_foreground = true;
      break;
    case 's':
      opts->fmt = SHELL_SH;
      break;
    case 'c':
      opts->fmt = SHELL_CSH;
      break;
    case 'n':
      opts->name_override = optarg;
      break;
    case 'h':
      usage(stdout);
      return 0;
    default:
      usage(stderr);
      return 2;
    }
  }

  if (optind > 0 && optind <= argc && strcmp(argv[optind - 1], "--") == 0) {
    if (optind >= argc) {
      fprintf(stderr, "sshc: -- requires a command\n");
      return 2;
    }
    opts->mode = MODE_CMD;
    opts->cmd_index = optind;
    return -1;
  }

  if (optind < argc) {
    opts->mode = MODE_WRAP_SSH;
    opts->ssh_index = optind;
  }

  return -1;
}

int
main(int argc, char **argv)
{
  struct sshc_options opts;
  const char *upstream_sock;
  char *const *cmd_argv = NULL;
  char **ssh_wrapped_argv = NULL;
  char *ssh_forward_opt = NULL;
  const char *child_auth_sock = NULL;
  int child_status = 0;
  const char *agent_name = NULL;
  pid_t child_pid = -1;
  int server_rc;
  int parse_rc;

  umask(077);

  parse_rc = parse_options(argc, argv, &opts);
  if (parse_rc >= 0)
    return parse_rc;

  upstream_sock = getenv("SSH_AUTH_SOCK");
  if (!upstream_sock || upstream_sock[0] == '\0') {
    fprintf(stderr, "sshc: SSH_AUTH_SOCK is not set\n");
    return 1;
  }

  g_socket_path[0] = '\0';
  g_socket_dir[0] = '\0';

  if (opts.listen_arg) {
    if (strlen(opts.listen_arg) >= sizeof(g_socket_path)) {
      fprintf(stderr, "sshc: listen path too long\n");
      return 1;
    }
    strncpy(g_socket_path, opts.listen_arg, sizeof(g_socket_path) - 1);
    g_socket_path[sizeof(g_socket_path) - 1] = '\0';
  }
  else if (make_auto_socket_path(g_socket_path, sizeof(g_socket_path),
                                 g_socket_dir, sizeof(g_socket_dir)) < 0) {
    fprintf(stderr, "sshc: failed to create automatic socket path\n");
    return 1;
  }

  g_listen_fd = create_listen_socket(g_socket_path);
  if (g_listen_fd < 0) {
    fprintf(stderr, "sshc: failed to bind socket: %s\n", g_socket_path);
    cleanup_socket();
    return 1;
  }

  if (install_signal_handlers() < 0) {
    fprintf(stderr, "sshc: failed to install signal handlers\n");
    close(g_listen_fd);
    cleanup_socket();
    return 1;
  }

  atexit(cleanup_socket);

  if (opts.name_override)
    agent_name = opts.name_override;

  if (opts.mode == MODE_CMD) {
    cmd_argv = &argv[opts.cmd_index];
    child_auth_sock = g_socket_path;
  }
  else if (opts.mode == MODE_WRAP_SSH) {
    int rem = argc - opts.ssh_index;
    size_t forward_len;

    forward_len = strlen("ForwardAgent=") + strlen(g_socket_path) + 1;
    ssh_forward_opt = malloc(forward_len);
    if (!ssh_forward_opt) {
      fprintf(stderr, "sshc: out of memory\n");
      return 1;
    }
    if (snprintf(ssh_forward_opt, forward_len, "ForwardAgent=%s",
                 g_socket_path) >= (int)forward_len) {
      fprintf(stderr, "sshc: failed to build ssh option\n");
      free(ssh_forward_opt);
      return 1;
    }

    ssh_wrapped_argv = calloc((size_t)rem + 4, sizeof(char *));
    if (!ssh_wrapped_argv) {
      fprintf(stderr, "sshc: out of memory\n");
      free(ssh_forward_opt);
      return 1;
    }
    ssh_wrapped_argv[0] = (char *)"ssh";
    ssh_wrapped_argv[1] = (char *)"-o";
    ssh_wrapped_argv[2] = ssh_forward_opt;
    for (int i = 0; i < rem; i++)
      ssh_wrapped_argv[i + 3] = argv[opts.ssh_index + i];
    ssh_wrapped_argv[rem + 3] = NULL;
    cmd_argv = ssh_wrapped_argv;
    child_auth_sock = upstream_sock;
    if (!agent_name)
      agent_name = infer_name_from_ssh_args(rem, &argv[opts.ssh_index]);
  }

  if (!agent_name)
    agent_name = "ssh";

  if (!cmd_argv) {
    if (!opts.debug_foreground) {
      pid_t pid = fork();
      if (pid < 0) {
        fprintf(stderr, "sshc: fork failed\n");
        return 1;
      }
      if (pid > 0) {
        print_env_lines(g_socket_path, pid, opts.fmt);
        return 0;
      }
      if (daemonize_self() < 0)
        return 1;
    }
    else
      print_env_lines(g_socket_path, getpid(), opts.fmt);

    server_rc = run_server_loop(g_listen_fd, upstream_sock, DEFAULT_SSH_ASKPASS,
                                agent_name, -1, NULL);
    free(ssh_wrapped_argv);
    return server_rc == 0 ? 0 : 1;
  }

  if (spawn_child((char *const *)cmd_argv, child_auth_sock, &child_pid) < 0) {
    fprintf(stderr, "sshc: failed to spawn child command\n");
    free(ssh_forward_opt);
    free(ssh_wrapped_argv);
    return 1;
  }

  server_rc = run_server_loop(g_listen_fd, upstream_sock, DEFAULT_SSH_ASKPASS,
                              agent_name, child_pid, &child_status);

  if (server_rc < 0) {
    kill(child_pid, SIGTERM);
    waitpid(child_pid, &child_status, 0);
    free(ssh_forward_opt);
    free(ssh_wrapped_argv);
    return 1;
  }

  if (waitpid(child_pid, &child_status, 0) < 0 && errno != ECHILD) {
    free(ssh_forward_opt);
    free(ssh_wrapped_argv);
    return 1;
  }

  free(ssh_forward_opt);
  free(ssh_wrapped_argv);
  return status_to_exit_code(child_status);
}
