int gt_pointer_store(int seed, int value) {
    int target = seed;
    int *ptr = &target;
    /*@flow:pointee_write*/ *ptr = /*@flow:value_read*/ value;
    return target;
}
