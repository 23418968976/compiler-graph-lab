int gt_heap_separation(int first_value, int second_value) {
    /*@flow:first_object*/ int *first = new int;
    /*@flow:second_object*/ int *second = new int;
    /*@flow:first_write*/ * /*@flow:first_store_pointer*/ first = first_value;
    /*@flow:second_write*/ * /*@flow:second_store_pointer*/ second = second_value;
    return /*@flow:first_read*/ * /*@flow:first_return_pointer*/ first;
}
