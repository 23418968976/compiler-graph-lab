using GtFunction = int (*)(int);

int gt_indirect_unknown(GtFunction function_pointer, int value) {
    return function_pointer(value);
}
