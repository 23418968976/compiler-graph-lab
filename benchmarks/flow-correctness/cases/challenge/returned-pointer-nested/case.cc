int *gt_pointer_identity(int *pointer) {
    return pointer;
}

int *gt_pointer_wrapper(int *pointer) {
    return gt_pointer_identity(pointer);
}

int gt_pointer_nested_caller(int input) {
    int *alias = gt_pointer_wrapper(&input);
    return *alias;
}
