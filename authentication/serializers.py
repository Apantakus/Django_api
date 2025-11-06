from rest_framework import serializers
from authentication.models import User 

class UserSerializer(serializers.ModelSerializer):
    profile_picture_url = serializers.SerializerMethodField()
    
    class Meta:
        model = User
        fields = ['id', 'email', 'username', 'first_name', 'last_name', 
                  'profile_picture_url', 'phone_number', 'is_verified', 
                  'created_at',]
        #read only fields are the fields that should not be editable directly from the API
        read_only_fields = ['id', 'email','is_verified', 'created_at', 'profile_picture_url']
        
        
    def get_profile_picture_url(self, obj):
        if obj.profile_picture:
            return self.context['request'].build_absolute_uri(obj.profile_picture.url)
        return None