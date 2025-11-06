def standardized_response(success=True, data=None, error=None, message=None, **kwargs):
   """Creates a standardized API response format.
   Args:
       success (bool): Whether the opearion was successful. Defaults to true
       data (dict or list, optional): Data to return. Defaults to None.
       error (str, optional): Error message if the request failed. Defaults to None
       message (str, optional): Additional message to include in the response. Defaults to None.
       **kwargs: Additional key-value pairs to include in the response.
       
       Returns:
           dict: Standardized formatted response dictionary.
   
   """
   response = {"success": success}
   
   if data is not None:
       response["data"] = data
   if error is not None:
       response["error"] = error
   if message is not None:
       response["message"] = message
    
   #add any additional field
   for key, value in kwargs.items():
       response[key] = value
   return response    
   