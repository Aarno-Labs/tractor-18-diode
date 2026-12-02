# -*- Python -*-

# If COMFORT_FUZZ_HOME is not configured we don't run these tests
comfortfuzz = os.environ.get("COMFORT_FUZZ_HOME")

if not comfortfuzz:
    config.unsupported = True
else:
    # XXX: Blindly overriding existing values for these env vars :D
    env_vars = {
        'PYTHONPATH': comfortfuzz,
        'LD_LIBRARY_PATH': os.path.join(comfortfuzz, 'comfort-env', 'lib'),
    }
    config.environment.update(env_vars)

    comfort_python = os.path.join(comfortfuzz, 'comfort-env', 'bin', 'python')
    # In jenkins we don't use a virtualenv, detect that and revert back to
    # normal python
    if not os.path.exists(comfort_python):
        comfort_python = 'python'
    validate_script = os.path.join(comfortfuzz, 'tests', 'validate_dfsan_inlined_calcs.py')
    equiv_script = os.path.join(comfortfuzz, 'tests', 'check_calcs_equiv.py')
    dict_validate_script = os.path.join(comfortfuzz, 'tests', 'validate_dfsan_dict_calcs.py')

    config.substitutions.append(
        ("%validate_inlined_calcs ", "%s %s " % (comfort_python, validate_script)))
    config.substitutions.append(
        ("%validate_dict_calcs ", "%s %s " % (comfort_python, dict_validate_script)))
    config.substitutions.append(
        ("%check_calcs_equiv ", "%s %s " % (comfort_python, equiv_script)))
    
    config.substitutions.append(
        ("%opt ", " -O2 -fno-unroll-loops -fno-vectorize -fno-slp-vectorize "))
