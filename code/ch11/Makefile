CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -I../include -pthread
LDFLAGS := -pthread
TARGET  := concurrency_and_percpu

.PHONY: all run clean

all: $(TARGET)

$(TARGET): concurrency_and_percpu.c ../include/raw_bpf.h ../include/bpf_insn_macros.h ../include/tiny_disasm.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
