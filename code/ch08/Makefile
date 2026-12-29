CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -I../include
TARGET  := verifier_conversations

.PHONY: all run clean

all: $(TARGET)

$(TARGET): verifier_conversations.c ../include/raw_bpf.h ../include/bpf_insn_macros.h ../include/tiny_disasm.h
	$(CC) $(CFLAGS) -o $@ verifier_conversations.c

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
