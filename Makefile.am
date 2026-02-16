bin_PROGRAMS = sshc

sshc_SOURCES = sshc.c
AM_CPPFLAGS = -I$(top_builddir)

EXTRA_DIST = LICENSE README.md sshc.1.md sshc.1

CLEANFILES = *~

maintainer-clean-local:
	+@echo rm -rf `sed -ne 's!^/!!p' .gitignore` Makefile.in
	rm -rf `sed -ne 's!^/!!p' .gitignore` Makefile.in

sshc.1: sshc.1.md
	-pandoc -s -w man sshc.1.md -o sshc.1
	@touch sshc.1
