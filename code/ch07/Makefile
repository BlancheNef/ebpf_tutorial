CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -I../include
TARGET  := test_run_lab

.PHONY: all run clean

all: $(TARGET)

$(TARGET): test_run_lab.c ../include/raw_bpf.h ../include/bpf_insn_macros.h ../include/tiny_disasm.h
	$(CC) $(CFLAGS) -o $@ test_run_lab.c

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
