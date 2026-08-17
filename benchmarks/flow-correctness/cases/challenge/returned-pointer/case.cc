int *gt_return_pointer(int *pointer) {
    return pointer;
}

int gt_return_pointer_caller(int input) {
    int *alias = gt_return_pointer(&input);
    return *alias;
}
