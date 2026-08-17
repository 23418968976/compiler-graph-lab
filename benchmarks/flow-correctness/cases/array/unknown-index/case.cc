int gt_array_unknown(int x, int y, int z, int index) {
    int values[2];
    /*@flow:index0_write*/ values[0] = x;
    /*@flow:index1_write*/ values[1] = y;
    /*@flow:unknown_write*/ values[index] = z;
    return /*@flow:index0_read*/ values[0];
}
