CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra
CPPFLAGS += -I.
LDLIBS += -ldl -pthread

main: main.o bind.o exports.o tlv.o tlv_x86.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

main.o bind.o exports.o tlv.o: machctrl.h libsystem-provider.h mach-o/loader.h mach/machine.h mach/vm_prot.h
bind.o: mach-o/fixup-chains.h

.PHONY: clean
clean:
	$(RM) main main.o bind.o exports.o tlv.o tlv_x86.o
