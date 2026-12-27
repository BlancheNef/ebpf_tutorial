CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -I../include
TARGET  := explore_sys_bpf

.PHONY: all run clean

all: $(TARGET)

$(TARGET): explore_sys_bpf.c ../include/raw_bpf.h ../include/bpf_insn_macros.h
	$(CC) $(CFLAGS) -o $@ explore_sys_bpf.c

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
