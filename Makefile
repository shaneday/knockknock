CC ?= cc
CPPFLAGS ?=
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wformat=2
LDFLAGS ?=
LDLIBS ?=

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
SYSTEMD_UNIT_DIR ?= $(PREFIX)/lib/systemd/system
DESTDIR ?=
KNOCKPORT ?= 9999
# Test override only; the handler still reads /etc/knockknock.secret.
SECRET_FILE ?= /etc/knockknock.secret

TARGET := build/knockknock
OBJECTS := build/main.o

.PHONY: all clean install uninstall test testmore

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS) $(LDLIBS)

build/main.o: src/main.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

build:
	mkdir -p $@

install: $(TARGET)
	@printf '%s\n' "$(KNOCKPORT)" | grep -Eq '^[1-9][0-9]{0,4}$$' && [ "$(KNOCKPORT)" -le 65535 ] || \
		{ echo 'KNOCKPORT must be an integer from 1 to 65535.' >&2; exit 1; }
	install -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(SYSTEMD_UNIT_DIR)"
	install -m 0755 $(TARGET) "$(DESTDIR)$(BINDIR)/knockknock"
	sed 's|^ListenDatagram=.*|ListenDatagram=0.0.0.0:$(KNOCKPORT)|' systemd/knockknock.socket > build/knockknock.socket
	install -m 0644 build/knockknock.socket "$(DESTDIR)$(SYSTEMD_UNIT_DIR)/"
	sed 's|^ExecStart=.*|ExecStart="$(BINDIR)/knockknock"|' systemd/knockknock.service > build/knockknock.service
	install -m 0644 build/knockknock.service "$(DESTDIR)$(SYSTEMD_UNIT_DIR)/"
	@[ -n "$(DESTDIR)" ] || [ -e "$(SECRET_FILE)" ] || \
		{ bash -o pipefail -c 'umask 077; set -C; od -An -N32 -tx1 /dev/urandom | tr -d " \n" > "$(SECRET_FILE)"' && \
		  echo "Created $(SECRET_FILE); keep the random secret or edit it before knocking."; }
	@[ -n "$(DESTDIR)" ] || systemctl daemon-reload
	@[ -n "$(DESTDIR)" ] || { ufw allow from 0.0.0.0/0 to any port $(KNOCKPORT) proto udp comment 'knockknock UDP listener' >/dev/null 2>&1 ||: ; }
	@[ -n "$(DESTDIR)" ] || { systemctl enable knockknock.socket && systemctl restart knockknock.socket; }
	@[ -n "$(DESTDIR)" ] || { type firehol >/dev/null 2>&1 && echo "FireHOL detected; see README.md for FireHOL setup." ||: ; }

uninstall:
	@[ -n "$(DESTDIR)" ] || systemctl disable --now knockknock.socket
	@[ -n "$(DESTDIR)" ] || systemctl stop knockknock.service
	rm -f "$(DESTDIR)$(BINDIR)/knockknock" \
		"$(DESTDIR)$(SYSTEMD_UNIT_DIR)/knockknock.socket" \
		"$(DESTDIR)$(SYSTEMD_UNIT_DIR)/knockknock.service"
	@[ -n "$(DESTDIR)" ] || systemctl daemon-reload

clean:
	rm -rf build

test:
	@echo "Running tests..."
	bash tests/install.sh
	bash tests/secret.sh
	bash tests/cleanup.sh
	bash tests/list.sh
	bash tests/docker.sh

# Doesn't cache well so a bit slow to run regularly
testmore: test
	type orb && bash tests/orbstack.sh
