"""Model combinations used by train_model.py (kept in their own module so model.joblib
can be loaded by the scanner and dashboard).

SubsetModel    a classifier that only looks at some columns
AveragedModel  averages the malware probability of several members

Why an ensemble? (see reports/ and the dashboard's Model lab)
  all-fields model  : few false alarms, but leans on the build timestamp, so faking a
                      few header fields evades it
  robust model      : ignores freely editable fields, so tampering doesn't work, but it
                      raises more false alarms on unfamiliar third-party software
  average of both   : keeps the low false-alarm rate AND most of the tamper resistance
"""
import numpy as np
from sklearn.base import BaseEstimator, ClassifierMixin, clone


class SubsetModel(ClassifierMixin, BaseEstimator):
    def __init__(self, estimator=None, columns=None):
        self.estimator = estimator
        self.columns = columns

    def fit(self, X, y):
        self.estimator_ = clone(self.estimator).fit(X[list(self.columns)], y)
        self.classes_ = self.estimator_.classes_
        return self

    def predict_proba(self, X):
        return self.estimator_.predict_proba(X[list(self.columns)])

    def predict(self, X):
        return self.classes_[np.argmax(self.predict_proba(X), axis=1)]


class AveragedModel(ClassifierMixin, BaseEstimator):
    def __init__(self, members=None):
        self.members = members

    def fit(self, X, y):
        self.members_ = [clone(m).fit(X, y) for m in self.members]
        self.classes_ = self.members_[0].classes_
        return self

    def predict_proba(self, X):
        return np.mean([m.predict_proba(X) for m in self.members_], axis=0)

    def predict(self, X):
        return self.classes_[np.argmax(self.predict_proba(X), axis=1)]

    def member_probabilities(self, X):
        return [float(m.predict_proba(X)[0, 1]) for m in self.members_]
