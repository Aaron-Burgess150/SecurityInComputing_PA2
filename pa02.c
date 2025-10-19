/*============================================================================
| Assignment: pa02 - Encrypting a plaintext file using the Hill cipher
|
|       Author: Aaron Burgess
|       Language: c, c++, Java, go, python, rust
|       To Compile: javac pa02.java
|           gcc -o pa02 pa02.c
|           g++ -o pa02 pa02.cpp
|           go build pa02.go
|           rustc pa02.rs
|
        To Execute: java -> java pa02 kX.txt pX.txt
|           or c++ -> ./pa02 kX.txt pX.txt
|           or c -> ./pa02 kX.txt pX.txt
|           or go -> ./pa02 kX.txt pX.txt
|           or rust -> ./pa02 kX.txt pX.txt
|           or python -> python3 pa02.py kX.txt pX.txt
|       where kX.txt is the keytext file and pX.txt is plaintext file
|
|       Note:
|           All input files are simple 8 bit ASCII input
|           All execute commands above have been tested on Eustis
|
|       Class: CIS3360 - Security in Computing - Summer 2025
|       Instructor: McAlpin
|       Due Date: October 19, 2025
+===========================================================================*/


#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>

char* hillCipher(int key_size, int** key_matrix, char* plaintext_string, int* characterCnt); //int* to change in func.

int main(int argc, char** argv) {
    //arg-counter (1-based), array of strings that contains the arguments themselves

    FILE *keytext_file = fopen(argv[1], "r"); // open file for reading

    if (keytext_file == NULL) { // open fails to open named file
        fprintf(stderr, "File failed to open!\n");
        return 1;
    }

    int key_size = 0; //key_size x key_size matrix is the key
    fscanf(keytext_file, "%d", &key_size);

    //allocate space for a 2D array of key_size by key_size
    int **key_matrix = (int**)calloc(key_size, sizeof(int*));
    if (key_matrix == NULL) { //check if failed
        fprintf(stderr, "Memory allocation failed for key_matrix!\n");
        fclose(keytext_file);
        return 1;
    }

    //allocate space for each column in the key matrix -- allocate space for each row in 2D array
    for (int i = 0; i < key_size; i++) {
        key_matrix[i] = (int*)calloc(key_size, sizeof(int));
        if (key_matrix[i] == NULL) { //check if failed for each row
            fprintf(stderr, "Memory allocation failed for key_matrix!\n");
            for (int j = 0; j < i; j++) { //free if failed
                free(key_matrix[j]);
            }
            free(key_matrix);
            return 1;
        }
    }

    //read in the entire key matrix
    for (int i = 0; i < key_size; i++) {
        for (int j = 0; j < key_size; j++) {
            if (fscanf(keytext_file, "%d", &key_matrix[i][j]) == EOF) { //read it and save until you reach the end
                fprintf(stderr, "No more values to read!\n");
            }
        }
    }
    fclose(keytext_file);

    FILE *plaintext_file = fopen(argv[2], "r"); // open file for reading
    if (plaintext_file == NULL) { // open fails to open named file
        fprintf(stderr, "File failed to open!\n");
        for (int j = 0; j < key_size; j++) {
            free(key_matrix[j]);
        }
        free(key_matrix);
        return 1;
    }

    char* plaintext_string = (char*)malloc(10000);
    if (plaintext_string == NULL) {
        fprintf(stderr, "Memory allocation failed!\n");
        for (int j = 0; j < key_size; j++) {
            free(key_matrix[j]);
        }
        free(key_matrix);
        return 1;
    }

    int characterCnt = 0;
    char character;
    while ((character = fgetc(plaintext_file)) != EOF) {
        if ((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')) { //is it a letter?
            if (character >= 'A' && character <= 'Z') { //is it uppercase?
                character = (char)(character + 32); //change it to lowercase
            }
            plaintext_string[characterCnt] = character;
            characterCnt++;
        }
    }
    plaintext_string[characterCnt] = '\0'; //add null terminator
    fclose(plaintext_file);

    char* encrypted_string = hillCipher(key_size, key_matrix, plaintext_string, &characterCnt); //call encryption func.
    if (encrypted_string == NULL) { //returns NULL if allocation failed so free it all
        fprintf(stderr, "Memory allocation failed!\n");
        //free key_matrix
        for (int j = 0; j < key_size; j++) {
            free(key_matrix[j]);
        }
        free(key_matrix);

        //free plaintext_string
        free(plaintext_string);

        return 1;
    }

    //output
    printf("Key matrix:\n");
    for (int i = 0; i < key_size; i++) {
        for (int j = 0; j < key_size; j++) {
            printf("%4d", key_matrix[i][j]);
        }
        puts(""); //\n after each row
    }

    printf("\nPlaintext:\n");
    for(int i = 0; i<characterCnt; i++) {
        printf("%c", plaintext_string[i]);
        if ((i + 1) % 80 == 0) printf("\n");
    }
    printf("\n");


    printf("\nCiphertext:\n");
    for(int i = 0; i<characterCnt; i++) {
        printf("%c", encrypted_string[i]);
        if ((i + 1) % 80 == 0) printf("\n");
    }
    printf("\n");

    //free key_matrix
    for (int j = 0; j < key_size; j++) {
        free(key_matrix[j]);
    }
    free(key_matrix);

    //free plaintext_string
    free(plaintext_string);

    //free encrypted_string
    free(encrypted_string);

    return 0;
}

char* hillCipher(int key_size, int** key_matrix, char* plaintext_string, int* characterCnt) {
/*  matrix multiplication pseudocode given
    if (A.columns != B.rows){
        error incompatible dimensions
    }else{
        let C be a new A.rows X B.columns matrix
        for (i = 1 → A.rows){
            for (j = 1 → B.columns){
                ci,j = 0
                for (k = 1 → A.columns){
                    ci,j = ci,j + ai,k × bk,j
                }
            }
        }
        return C
    }

    parameters in terms of pseudocode: k, A (kxk) matrix, B (kx1) matrix, to figure out padding (not in pseudocode)
                                       C is the encrypted_string
*/

    int remainder = (*characterCnt) % key_size; //do you need padding
    if (remainder != 0) {
        int padded_x = key_size - remainder; //how much padding
        for (int i = 0; i < padded_x; i++) {
            plaintext_string[*characterCnt] = 'x';
            (*characterCnt)++;
        }
    }

    char* encrypted_string = (char*)malloc((*characterCnt)+1); //+1 for \0, C in pseudocode
    if (encrypted_string == NULL) {
        fprintf(stderr, "Memory allocation failed!\n");
        return NULL;
    }

    int groups = (*characterCnt) / key_size;

    for (int i = 0; i < groups; i++) { //for each grouping of letters
        for (int j = 0; j < key_size; j++) { //for each row of the key
            int running_sum = 0;
            for (int k = 0; k < key_size; k++) { //for each column of the key, gives exact cell
                int plaintext_cursor = (i * key_size) + k; //group number*group size + next letter in group of plaintext
                running_sum += key_matrix[j][k] * (plaintext_string[plaintext_cursor] - 'a');
            }

            int ciphertext_cursor = (i * key_size) + j; //group number*group size + next letter in group of ciphertext
            encrypted_string[ciphertext_cursor] = (char)((running_sum % 26) + 'a');
        }
    }

    encrypted_string[*characterCnt] = '\0'; //adding null terminator
    return encrypted_string;
}


/*=============================================================================
| I Aaron Burgess (5647569) affirm that this program is
| entirely my own work and that I have neither developed my code together with
| any another person, nor copied any code from any other person, nor permitted
| my code to be copied or otherwise used by any other person, nor have I
| copied, modified, or otherwise used programs created by others. I acknowledge
| that any violation of the above terms will be treated as academic dishonesty.
+=============================================================================*/