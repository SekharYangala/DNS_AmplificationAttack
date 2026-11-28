#!/bin/bash

echo "Resetting XDP statistics..."

sudo bpftool map deleteall name source_map
sudo bpftool map deleteall name global_map

for key in 0 1 2 3
do
    sudo bpftool map update name stats_map \
        key hex $(printf "%02x 00 00 00" $key) \
        value hex 00 00 00 00 00 00 00 00
done

echo "All XDP maps reset successfully."
