int gt_array_constants(int x, int y) {
    int values[2];
    /*@flow:index0_write*/ values[0] = x;
    /*@flow:index1_write*/ values[1] = y;
    /*@flow:first_def*/ int first = /*@flow:index0_read*/ values[0];
    /*@flow:second_def*/ int second = /*@flow:index1_read*/ values[1];
    return /*@flow:first_read*/ first + /*@flow:second_read*/ second;
}
