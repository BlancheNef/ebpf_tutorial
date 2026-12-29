CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -I../include
TARGET  := helpers_and_null_refinement

.PHONY: all run clean

all: $(TARGET)

$(TARGET): helpers_and_null_refinement.c ../include/raw_bpf.h ../include/bpf_insn_macros.h ../include/tiny_disasm.h
	$(CC) $(CFLAGS) -o $@ helpers_and_null_refinement.c

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
