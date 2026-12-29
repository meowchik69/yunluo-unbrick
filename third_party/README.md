# third_party

`setup.sh` clones the external dependency here:

```
git clone --depth 1 https://github.com/bkerler/mtkclient.git third_party/mtkclient
```

The toolkit sets `sys.path` to this checkout automatically (or honours
`MTKCLIENT_DIR`). No mtkclient source is redistributed in this repository.
