int gt_pointer_load(int input) {
    int target = input;
    int *ptr = &target;
    /*@flow:out_def*/ int out = /*@flow:pointee_read*/ *ptr;
    return out;
}
