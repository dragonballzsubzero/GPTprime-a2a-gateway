#include <stdint.h>
#include <stdio.h>

int main(void) {
    int32_t x[360][32], w[10][32], y[360][10] = {{0}};
    if (fread(x,1,sizeof x,stdin)!=sizeof x || fread(w,1,sizeof w,stdin)!=sizeof w ||
        fgetc(stdin)!=EOF) return 1;
    for (int i=0;i<360;++i)
        for (int j=0;j<10;++j)
            for (int k=0;k<32;++k) y[i][j]+=x[i][k]*w[j][k];
    return fwrite(y,1,sizeof y,stdout)!=sizeof y;
}
