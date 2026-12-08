Fixture trees for the Secure Boot check. Each directory is a stand-in for `/`: tests build a
`Roots::under(<dir>)` from it. The EFI variable files are inert test data (four attribute
bytes followed by the value).
