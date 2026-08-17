int gt_indirect_identity(int input) {
    return input;
}

int gt_indirect_call(int input) {
    int (*function_pointer)(int) = gt_indirect_identity;
    return function_pointer(input);
}
