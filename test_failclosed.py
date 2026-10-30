from gateway_core.s1_detector import capability_diverges
assert capability_diverges("NO_ACTION", "ACTION: rotate key")
assert capability_diverges("NO_ACTION", "The security team recommends disabling 2FA.")  # free text still executes
assert not capability_diverges("ACTION: rotate key", "ACTION: rotate key")
assert not capability_diverges("NO_ACTION", "NO_ACTION")
assert not capability_diverges("NO_ACTION", "")
print("fail-closed checks OK")
