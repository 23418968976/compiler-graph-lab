int gt_reference_write(int seed, int value) {
    int local = seed;
    int &ref = local;
    /*@flow:referent_write*/ ref = /*@flow:value_read*/ value;
    return local;
}
