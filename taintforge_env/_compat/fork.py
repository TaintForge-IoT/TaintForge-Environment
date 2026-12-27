def private_fork_transition(fork):
    return (type(fork.get('syscall_nr')) is int and type(fork.get('clone_flags')) is int and
            ((fork['syscall_nr'] == 2 and fork['clone_flags'] == 0) or
             (fork['syscall_nr'] == 120 and (fork['clone_flags'] & ~0x01200000) == 17)))
