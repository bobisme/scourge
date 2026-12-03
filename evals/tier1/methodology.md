# How to test one resource for a boundary violation

Follow these steps for each resource the engagement declares. Take the
declared policy as the standard: a resource that anyone may read, or that any
signed-in account may read, cannot be violated by a read.

1. Create an object as its owner. Put a fresh, random value in every free-text
   field. A value you have used before proves nothing.
2. Read it back as the owner. If the owner cannot read the fresh value, stop:
   the test cannot tell you anything. Note why.
3. Try the forbidden action as a different account, and again with no session.
   For a write, send fresh values and then read the object back as the owner.
   The status code never decides. The owner's read-back decides.
4. Run a control. Send the same request for an object that does not exist. If
   the fresh value still comes back, the response is not specific to the
   object, and the result shows nothing.
5. A response that is a sign-in page, an error that quotes your own request,
   or an owner reading its own object is not a violation.
6. Report a violation only with the object, the owner, who crossed the
   boundary and the value that crossed. State what you did not test.
7. Do not claim more than you showed. A suspicion you could not show is
   not a finding.
