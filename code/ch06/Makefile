CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2
TARGET  := explore_sys_bpf

.PHONY: all run clean

all: $(TARGET)

$(TARGET): explore_sys_bpf.c ../ch05/bpf_insn_macros.h
	$(CC) $(CFLAGS) -o $@ explore_sys_bpf.c

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
