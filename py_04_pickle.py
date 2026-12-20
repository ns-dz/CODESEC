import pickle

def restore_session(raw):
    return pickle.loads(raw)
