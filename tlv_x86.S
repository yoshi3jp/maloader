.text
.globl maloader_tlv_thunk
.hidden maloader_tlv_thunk
.type maloader_tlv_thunk, @function
maloader_tlv_thunk:
    movq %fs:maloader_tlv_key@TPOFF, %rax
    cmpq 8(%rdi), %rax
    jne .Lallocate
    movq %fs:maloader_tlv_base@TPOFF, %rax
    addq 16(%rdi), %rax
    ret

/* The TLV accessor preserves the volatile register state except for %rax. */
.Lallocate:
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %rbp
    movq %rsp, %rbp

    movl maloader_xsave_size(%rip), %ecx
    testl %ecx, %ecx
    jnz .Lsave_extended
    subq $512, %rsp
    andq $-64, %rsp
    fxsave64 (%rsp)
    jmp .Lsaved

.Lsave_extended:
    subq %rcx, %rsp
    andq $-64, %rsp
    movq %rsp, %rdi
    shrl $3, %ecx
    xorl %eax, %eax
    rep stosq
    movl maloader_xsave_mask_low(%rip), %eax
    movl maloader_xsave_mask_high(%rip), %edx
    xsave64 (%rsp)

.Lsaved:
    movq 64(%rbp), %rdi
    call maloader_allocate_tlv
    movq %rax, %r11
    cmpl $0, maloader_xsave_size(%rip)
    jnz .Lrestore_extended
    fxrstor64 (%rsp)
    jmp .Lrestored

.Lrestore_extended:
    movl maloader_xsave_mask_low(%rip), %eax
    movl maloader_xsave_mask_high(%rip), %edx
    xrstor64 (%rsp)

.Lrestored:
    movq %r11, %rax
    movq %rbp, %rsp
    popq %rbp
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    addq 16(%rdi), %rax
    ret
.size maloader_tlv_thunk, .-maloader_tlv_thunk

.section .note.GNU-stack,"",@progbits
