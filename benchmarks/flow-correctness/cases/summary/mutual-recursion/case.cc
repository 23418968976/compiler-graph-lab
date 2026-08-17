int gt_recursive_right(int value, int depth);

int gt_recursive_left(int value, int depth) {
    if (depth <= 0) return value;
    return gt_recursive_right(value, depth - 1);
}

int gt_recursive_right(int value, int depth) {
    if (depth <= 0) return value;
    return gt_recursive_left(value, depth - 1);
}
