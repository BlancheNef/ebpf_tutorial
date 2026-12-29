CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -I../include
TARGET  := maps_and_relocs

.PHONY: all run clean

all: $(TARGET)

$(TARGET): maps_and_relocs.c ../include/raw_bpf.h ../include/bpf_insn_macros.h ../include/tiny_disasm.h
	$(CC) $(CFLAGS) -o $@ maps_and_relocs.c

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
