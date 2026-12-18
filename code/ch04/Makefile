CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2
TARGET  := decode_insn

.PHONY: all run clean

all: $(TARGET)

$(TARGET): decode_insn.c
	$(CC) $(CFLAGS) -o $@ $<

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
