CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2
TARGET  := test_run_lab

.PHONY: all run clean

all: $(TARGET)

$(TARGET): test_run_lab.c ../ch05/bpf_insn_macros.h
	$(CC) $(CFLAGS) -o $@ test_run_lab.c

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
