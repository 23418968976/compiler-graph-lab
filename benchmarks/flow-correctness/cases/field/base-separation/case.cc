struct Pair { int left; };

int gt_field_base(int input, int other) {
    /*@flow:first_object*/ Pair first;
    /*@flow:second_object*/ Pair second;
    /*@flow:first_write*/ first.left = input;
    /*@flow:second_write*/ second.left = other;
    return /*@flow:first_read*/ first.left;
}
