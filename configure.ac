AC_INIT([sshc], [0.1.0], [public-domain])
AC_CONFIG_SRCDIR([sshc.c])
AC_CONFIG_HEADERS([config.h])

AM_INIT_AUTOMAKE([foreign])
AC_USE_SYSTEM_EXTENSIONS
AC_PROG_CC

AC_PATH_PROG([SSH_PATH], [ssh])
AS_IF([test -z "$SSH_PATH"], [
  AC_MSG_ERROR([could not find ssh in PATH])
])

AC_ARG_WITH([ssh-askpass],
  [AS_HELP_STRING([--with-ssh-askpass=PATH], [override ssh-askpass path])],
  [with_ssh_askpass="$withval"],
  [with_ssh_askpass=""])

askpass_candidate=""

AC_MSG_CHECKING([for ssh-askpass])

AS_IF([test -n "$with_ssh_askpass"], [
  askpass_candidate="$with_ssh_askpass"
  AS_IF([test ! -x "$askpass_candidate"], [
    AC_MSG_WARN([--with-ssh-askpass path is not executable or does not exist: $askpass_candidate])
  ])
], [
  ssh_dir=`dirname "$SSH_PATH"`

  for p in \
    "$ssh_dir/ssh-askpass" \
    "$ssh_dir/x11-ssh-askpass" \
    "$ssh_dir/../lib/ssh/ssh-askpass" \
    "$ssh_dir/../lib/x11-ssh-askpass" \
    "$ssh_dir/../libexec/ssh-askpass"; do
    if test -x "$p"; then
      askpass_candidate="$p"
      break
    fi
  done

  if test -z "$askpass_candidate"; then
    if test "x$prefix" = "xNONE"; then
      prefix_for_search="$ac_default_prefix"
    else
      prefix_for_search="$prefix"
    fi

    for p in \
      "$prefix_for_search/bin/ssh-askpass" \
      "$prefix_for_search/bin/x11-ssh-askpass" \
      "$prefix_for_search/lib/ssh/ssh-askpass" \
      "$prefix_for_search/lib/x11-ssh-askpass" \
      "$prefix_for_search/libexec/ssh-askpass"; do
      if test -x "$p"; then
        askpass_candidate="$p"
        break
      fi
    done
  fi

  if test -z "$askpass_candidate"; then
    for p in \
      "/usr/bin/ssh-askpass" \
      "/usr/bin/x11-ssh-askpass" \
      "/usr/lib/ssh/ssh-askpass" \
      "/usr/lib/x11-ssh-askpass" \
      "/usr/libexec/ssh-askpass"; do
      if test -x "$p"; then
        askpass_candidate="$p"
        break
      fi
    done
  fi
])

AS_IF([test -z "$askpass_candidate"], [
  AC_MSG_RESULT([not found])
  AC_MSG_ERROR([could not locate ssh-askpass; use --with-ssh-askpass=PATH to override])
])

if askpass_normalized=`readlink -f "$askpass_candidate" 2>/dev/null`; then
  if test -n "$askpass_normalized"; then
    askpass_candidate="$askpass_normalized"
  fi
fi

AC_MSG_RESULT([$askpass_candidate])

AC_DEFINE_UNQUOTED([DEFAULT_SSH_ASKPASS], ["$askpass_candidate"],
  [Default ssh-askpass path])

AC_SUBST([SSH_PATH])

AC_CONFIG_FILES([
  Makefile
])
AC_OUTPUT
