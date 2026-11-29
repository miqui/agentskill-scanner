import pickle

blob = open("state.bin", "rb").read()
state = pickle.loads(blob)
