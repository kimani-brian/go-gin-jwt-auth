package main

import (
	"go-jwt-auth/controllers"  // Changed to go-jwt-auth
	"go-jwt-auth/initializers" // Changed to go-jwt-auth
	"go-jwt-auth/middleware"   // Changed to go-jwt-auth
	"go-jwt-auth/models"       // Changed to go-jwt-auth
	"net/http"

	"github.com/gin-gonic/gin"
)

func init() {
	initializers.LoadEnvVariables()
	initializers.ConnectToDb()

	// Automatically creates the Postgres database table based on our User struct
	initializers.DB.AutoMigrate(&models.User{})
}

func main() {
	r := gin.Default()

	// Public Routes
	r.POST("/signup", controllers.Signup)
	r.POST("/login", controllers.Login)

	// Protected Route Group
	protected := r.Group("/")
	protected.Use(middleware.RequireAuth) // Attach the middleware
	{
		protected.GET("/dashboard", func(c *gin.Context) {
			// Retrieve the user we set in the middleware
			user, _ := c.Get("currentUser")

			c.JSON(http.StatusOK, gin.H{
				"message": "Welcome to the secret dashboard!",
				"user":    user,
			})
		})
	}

	// Run the server
	r.Run() // Listens on port 8080 by default
}
