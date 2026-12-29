CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -I../include
TARGET  := tiny_disasm

.PHONY: all run clean

all: $(TARGET)

$(TARGET): tiny_disasm.c ../include/bpf_insn_macros.h ../include/tiny_disasm.h
	$(CC) $(CFLAGS) -o $@ tiny_disasm.c

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
