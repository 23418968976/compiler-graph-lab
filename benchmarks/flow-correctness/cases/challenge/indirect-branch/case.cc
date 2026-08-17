int gt_branch_identity_a(int value) {
    return value;
}

int gt_branch_identity_b(int value) {
    return value;
}

int gt_indirect_branch(int value, bool choose_second) {
    int (*function_pointer)(int) = gt_branch_identity_a;
    if (choose_second) {
        function_pointer = gt_branch_identity_b;
    }
    return function_pointer(value);
}
