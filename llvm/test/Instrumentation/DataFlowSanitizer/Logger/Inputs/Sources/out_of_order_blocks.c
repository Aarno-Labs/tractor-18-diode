#include <stdio.h>
#include <stdlib.h>

void dump_image(unsigned char *image){
  while(1){
    printf("%d", *image);
    image++;
    if(*image == 0){
      break;
    }
  }
}

unsigned char* read_bytes(const char *fn)
{
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

unsigned long png_get_uint_31(unsigned char *b)
{
  unsigned int i = ((unsigned long)(*b) << 24) +
    ((unsigned long)(*(b + 1)) << 16) +
    ((unsigned long)(*(b + 2)) << 8) +
    (unsigned long)(*(b + 3));
  return i;
}

unsigned char* __attribute__((noinline)) loop(unsigned int width){
  unsigned int size = 500;

  #pragma nounroll
  for(int i = 0; i < width; i++){
    size *= i;
    size = size - width;
  }

  return malloc(size);
}

int main(int argc, char **argv)
{
  unsigned char *bytes = read_bytes(argv[1]);

  // Read width with corrent endianess
  unsigned char *b   = bytes+16;
  unsigned int width = png_get_uint_31(b);

  free(bytes);

  printf("width %u\n", width);

  unsigned char* image = loop(width);

  image[0] = 0xFF;
  image[width] = 0;

  dump_image(image);

  free(image);

  return 0;
}
