CC      ?= gcc
CFLAGS  ?= -O2 -g -fPIC -Wall -Wextra -Wno-unused-parameter
LDFLAGS ?= -shared -pthread
NYSE ?= $(HOME)/.var/app/org.vinegarhq.Sober

# The agent cannot read the environment inside the sandbox (Sober gives the
# Roblox process a scrubbed one), so its socket directory is baked in here.
CPPFLAGS += -DNYX_DIR_DEFAULT=\"$(NYSE)/nyx\"

OUT := ../sandbox
SRC := nyx_agent.c nyx_exec.c

all: $(OUT)/libnyx_agent.so

$(OUT)/libnyx_agent.so: $(SRC) nyx_exec.h
	@mkdir -p $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC)

clean:
	rm -f $(OUT)/libnyx_agent.so

.PHONY: all clean
