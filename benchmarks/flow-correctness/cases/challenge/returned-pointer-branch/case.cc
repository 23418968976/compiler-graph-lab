int *gt_pointer_branch(bool choose_first, int *first, int *second) {
    return choose_first ? first : second;
}
